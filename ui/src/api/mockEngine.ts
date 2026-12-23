import type {
  AegisSettings,
  AegisSettingsPatch,
  AnomalyAlert,
  AppTrafficSummary,
  AskToConnectDecision,
  AskToConnectPrompt,
  ConnectionQuery,
  ConnectionRecord,
  CreateFirewallRuleRequest,
  FirewallRule,
  FirewallRuleTarget,
  GeoMapNode,
  IpcErrorCode,
  OverviewSnapshot,
  QuickRuleRequest,
  RuleAction,
  ThroughputSample,
  TimeRange,
} from '../types/ipc';
import { total } from '../utils/format';
import { durations, matchesConnection, newestFirst } from './connections';
import { routes } from './fixtures';
import { applies, covers, expired, sameNetwork, target, type Flow } from './rules';

const day = 86400000;
const defaults: AegisSettings = {
  settingsVersion: 0,
  firewallEnabled: true,
  askToConnectEnabled: false,
  defaultOutboundAction: 'allow',
  historyRetentionDays: 90,
  uploadSpikeThresholdMbPerMin: 50,
  alertOnNewApp: true,
  alertOnNewCountry: true,
  mcpServerEnabled: true,
  geoipDbPath: null,
};
const defaultPriority = 100;
const verbs = { allow: 'Allow', block: 'Block', ask: 'Ask' };
const ipcError = (code: IpcErrorCode, message: string) => Object.assign(Error(message), { code });
/** Whether a target covers only a part of a program's traffic. */
const narrowed = (t: FirewallRuleTarget) =>
  !!(t.remoteIp || t.remoteCidr || t.domain || t.remotePort || t.protocol);
const pick = <T>(items: T[]) => items[Math.floor(Math.random() * items.length)];
const unique = (values: (string | undefined | null)[]) => [
  ...new Set(values.filter((v): v is string => !!v)),
];
function group(rows: ConnectionRecord[], key: (r: ConnectionRecord) => string) {
  const groups = new Map<string, ConnectionRecord[]>();
  for (const r of rows) {
    const id = key(r);
    if (!groups.has(id)) groups.set(id, []);
    groups.get(id)!.push(r);
  }
  return Array.from(groups.values());
}
function bytes(rows: ConnectionRecord[]) {
  return {
    bytesReceived: rows.reduce((n, r) => n + r.bytesReceived, 0),
    bytesSent: rows.reduce((n, r) => n + r.bytesSent, 0),
  };
}
function channel<T>() {
  const callbacks = new Set<(value: T) => void>();
  return {
    subscribe: (cb: (value: T) => void) => {
      callbacks.add(cb);
      return () => {
        callbacks.delete(cb);
      };
    },
    emit: (value: T) => callbacks.forEach((cb) => cb(value)),
  };
}
const id = () => crypto.randomUUID();
// Adjacent peaks share a slowly varying baseline with shorter independent bursts.
function wave(t: number) {
  return (
    0.16 +
    0.19 * Math.sin(t / 45) ** 2 +
    0.34 * Math.cos(t / 19) ** 4 +
    0.16 * Math.sin(t / 5) ** 2 +
    0.15 * Math.sin(t * 3.712) ** 2
  );
}
export class MockEngine {
  private settings = { ...defaults };
  private rules: FirewallRule[] = [];
  private sessionOnly = new Set<string>();
  private alerts: AnomalyAlert[] = [];
  private pending = new Map<string, AskToConnectPrompt>();
  private rows: ConnectionRecord[] = [];
  private samples: ThroughputSample[] = [];
  private elapsed = 0;
  readonly ticks = channel<ThroughputSample>();
  readonly connections = channel<ConnectionRecord>();
  readonly anomalies = channel<AnomalyAlert>();
  readonly prompts = channel<AskToConnectPrompt>();
  readonly settingsChanges = channel<AegisSettings>();
  constructor(private elevated = true) {
    const now = Date.now();
    this.createFirewallRule({
      name: 'Allow Visual Studio Code',
      target: target({ exePath: routes[1].process.exePath }),
      action: 'allow',
    });
    this.createFirewallRule({
      name: 'Block diagnostic telemetry',
      target: target({ domain: routes[4].domain }),
      action: 'block',
    });
    this.createFirewallRule({
      name: 'Block unsigned updater',
      target: target({ exePath: routes[8].process.exePath }),
      action: 'block',
    });
    let previous = 0;
    for (const window of [900000, 3600000, day, 7 * day, 30 * day, 90 * day]) {
      for (let i = 0; i < 102; i++) {
        const age = previous + Math.random() * (window - previous);
        const row = this.open(routes[i % routes.length], now - age);
        if (row.isActive) {
          const size = Math.round(
            (window - previous) *
              routes[i % routes.length].weight *
              Math.random() *
              (previous ? 0.24 : 9),
          );
          row.bytesReceived = size;
          row.bytesSent = Math.round(size * (0.08 + Math.random() * 0.25));
          row.isActive = !previous && i < 65;
        }
      }
      previous = window;
    }
    for (let i = 900; i > 0; i--) this.samples.push(this.historical(now - i * 1000));
    this.simulateAnomaly(1, now - 480000);
    this.simulateAnomaly(2, now - 130000);
    this.simulateAnomaly(0, now - 10000);
    this.measure(now);
  }
  /** How many connections were blocked in an interval, both ends included. */
  private blocks(from: number, to: number) {
    return this.rows.filter((r) => r.action === 'block' && r.firstSeenMs >= from && r.firstSeenMs <= to)
      .length;
  }
  private historical(timestampMs: number, from = timestampMs - 999, to = timestampMs): ThroughputSample {
    const t = timestampMs / 1000;
    return {
      timestampMs,
      downloadBps: Math.round(17000000 * wave(t)),
      uploadBps: Math.round(5000000 * wave(t * 1.3)),
      activeConnections: 40 + Math.floor(wave(t / 3) * 30),
      blockedCount: this.blocks(from, to),
    };
  }
  // The decisions follow crates/aegis-firewall: `StoredRule::weight`, `Policy::decide` and
  // `add_quick_rule`. The tests are the same, too.
  private weight({ id, action, priority }: Pick<FirewallRule, 'id' | 'action' | 'priority'>) {
    const saved = this.sessionOnly.has(id) ? 0 : 2;
    return priority * 8 + { ask: 0, allow: saved + 1, block: saved + 2 }[action];
  }
  /** The live rule that decides, the latest one of several equal ones. */
  private strongest(matches: (rule: FirewallRule) => boolean) {
    return this.rules
      .filter((r) => r.enabled && !expired(r) && matches(r))
      .sort((a, b) => this.weight(a) - this.weight(b))
      .at(-1);
  }
  verdict(flow: Flow): { action: RuleAction; ask: boolean; rule?: FirewallRule } {
    const { firewallEnabled, askToConnectEnabled, defaultOutboundAction } = this.settings;
    if (!firewallEnabled) return { action: 'allow', ask: false };
    const rule = this.strongest((r) => applies(r.target, flow));
    if (rule) return { action: rule.action, ask: rule.action === 'ask', rule };
    if (defaultOutboundAction === 'block') {
      // Without name resolution no rule could make a program work.
      const essential = flow.process.name === 'svchost.exe' && flow.remotePort === 53;
      return essential ? { action: 'allow', ask: false } : { action: 'block', ask: askToConnectEnabled };
    }
    const ask = askToConnectEnabled || defaultOutboundAction === 'ask';
    return { action: ask ? 'ask' : 'allow', ask };
  }
  /** Without elevation every connection goes through, whatever the rules say. */
  private enforced(action: RuleAction) {
    return action === 'block' && !this.elevated ? 'allow' : action;
  }
  private open(route: (typeof routes)[number], when: number) {
    const { weight, ...info } = route;
    const { action, ask, rule } = this.verdict(route);
    if (rule) rule.hitCount++;
    const row: ConnectionRecord = {
      ...info,
      id: id(),
      direction: 'outbound',
      action: this.enforced(action),
      localIp: '192.168.1.42',
      localPort: 49152 + Math.floor(Math.random() * 16000),
      firstSeenMs: Math.round(when),
      lastSeenMs: Math.round(when),
      bytesReceived: 0,
      bytesSent: 0,
      downloadBps: 0,
      uploadBps: 0,
      isActive: true,
    };
    row.isActive = row.action !== 'block';
    this.rows.unshift(row);
    if (ask && !this.asked(route)) this.ask(route);
    return row;
  }
  private measure(now: number) {
    const active = this.rows.filter((r) => r.isActive);
    const scale = active.reduce(
      (sum, r) => sum + routes.find((route) => route.remoteIp === r.remoteIp)!.weight,
      0,
    );
    const down = 17000000 * wave(now / 1000) * Math.min(scale / 200, 1);
    const up = 5000000 * wave((now / 1000) * 1.3) * Math.min(scale / 200, 1);
    let downloadBps = 0,
      uploadBps = 0;
    for (const row of active) {
      const share = routes.find((route) => route.remoteIp === row.remoteIp)!.weight / scale;
      row.downloadBps = Math.round(share * down * (0.5 + Math.random()));
      row.uploadBps = Math.round(share * up * (0.5 + Math.random()));
      row.bytesReceived += row.downloadBps;
      row.bytesSent += row.uploadBps;
      row.lastSeenMs = now;
      downloadBps += row.downloadBps;
      uploadBps += row.uploadBps;
    }
    const sample = {
      timestampMs: now,
      downloadBps,
      uploadBps,
      activeConnections: active.length,
      blockedCount: this.blocks(this.samples.at(-1)!.timestampMs + 1, now),
    };
    this.samples = [...this.samples.slice(-899), sample];
    this.ticks.emit(sample);
  }
  tick() {
    const now = Date.now();
    this.elapsed++;
    const active = this.rows.filter((row) => row.isActive);
    if (active.length && (active.length > 60 || Math.random() < 0.78)) {
      const row = pick(active);
      row.isActive = false;
      row.downloadBps = row.uploadBps = 0;
      this.connections.emit({ ...row });
    }
    const row = this.open(pick(routes), now);
    this.rows = this.rows.filter((r, i) => i < 3500 || r.isActive);
    this.measure(now);
    this.connections.emit({ ...row });
    if (this.elapsed % 90 === 0)
      this.simulateAnomaly(
        pick([
          0,
          2,
          ...(this.settings.alertOnNewCountry ? [1] : []),
          ...(this.settings.alertOnNewApp ? [3] : []),
        ]),
      );
  }
  getConnections(q: ConnectionQuery = {}) {
    const cutoff =
      Date.now() - Math.min(durations[q.range ?? 'all'], this.settings.historyRetentionDays * day);
    const offset = q.offset ?? 0;
    return this.rows
      .filter((r) => matchesConnection(r, q, cutoff))
      .sort(newestFirst)
      .slice(offset, q.limit === undefined ? undefined : offset + q.limit)
      .map((r) => ({ ...r }));
  }
  getAppSummaries(range: TimeRange): AppTrafficSummary[] {
    const { firewallEnabled, askToConnectEnabled, defaultOutboundAction } = this.settings;
    const unknown =
      defaultOutboundAction === 'allow' && askToConnectEnabled ? 'ask' : defaultOutboundAction;
    return group(this.getConnections({ range }), (r) => r.process.exePath)
      .map((rows) => {
        const { process, lastSeenMs } = rows[0];
        const rule = this.strongest(
          ({ target: t }) =>
            t.exePath?.toLowerCase() === process.exePath.toLowerCase() &&
            !narrowed(t) &&
            t.direction !== 'inbound',
        );
        return {
          ...process,
          ...bytes(rows),
          lastSeenMs,
          currentUploadBps: rows.reduce((n, r) => n + r.uploadBps, 0),
          currentDownloadBps: rows.reduce((n, r) => n + r.downloadBps, 0),
          activeConnections: rows.filter((r) => r.isActive).length,
          uniqueCountries: unique(rows.map((r) => r.geo?.countryCode)).length,
          uniqueDomains: unique(rows.map((r) => r.domain)).length,
          firewallStatus: firewallEnabled ? (rule?.action ?? unknown) : ('allow' as const),
        };
      })
      .sort((a, b) => total(b) - total(a));
  }
  getGeoNodes(range: TimeRange): GeoMapNode[] {
    return group(this.getConnections({ range }), (r) => r.geo!.city!).map((rows) => {
      rows.sort((a, b) => total(b) - total(a));
      return {
        ...rows[0].geo!,
        ...bytes(rows),
        connectionCount: rows.length,
        blockedCount: rows.filter((r) => r.action === 'block').length,
        topDomains: unique(rows.map((r) => r.domain)),
        topApps: unique(rows.map((r) => r.process.name)),
      };
    });
  }
  getOverview(range: TimeRange): OverviewSnapshot {
    const rows = this.getConnections({ range }),
      apps = this.getAppSummaries(range),
      latest = this.samples.at(-1)!;
    const span = Math.min(this.settings.historyRetentionDays * day, durations[range]);
    const interval = span / 150;
    const series =
      range === '15m'
        ? this.samples
        : Array.from({ length: 150 }, (_, i) => {
            const start = (Math.floor(latest.timestampMs / interval) - 149 + i) * interval;
            return this.historical(start, start, start + interval - 1);
          });
    const totals = bytes(rows);
    const enforcementStatus = !this.settings.firewallEnabled
      ? 'disabled'
      : this.elevated
        ? 'active'
        : 'not_elevated';
    return {
      totalBytesSent: totals.bytesSent,
      totalBytesReceived: totals.bytesReceived,
      currentUploadBps: latest.uploadBps,
      currentDownloadBps: latest.downloadBps,
      activeConnections: rows.filter((r) => r.isActive).length,
      uniqueApps: apps.length,
      blockedConnections: rows.filter((r) => r.action === 'block').length,
      unreadAnomalies: this.alerts.filter((a) => !a.acknowledged).length,
      firewallEnabled: this.settings.firewallEnabled,
      askToConnectEnabled: this.settings.askToConnectEnabled,
      isElevated: this.elevated,
      isMockMode: true,
      enforcementStatus,
      enforcementError: null,
      skippedRules: this.rules
        .filter((r) => enforcementStatus === 'active' && r.enabled && expired(r))
        .map(({ id, name }) => ({ id, name, reason: 'the rule has expired' })),
      series,
      topApps: apps.slice(0, 6),
    };
  }
  listFirewallRules() {
    return this.rules
      .filter((r) => !this.sessionOnly.has(r.id))
      .sort((a, b) => b.priority - a.priority)
      .map((r) => ({ ...r }));
  }
  createFirewallRule(request: CreateFirewallRuleRequest, sessionOnly = false) {
    const rule: FirewallRule = {
      priority: defaultPriority,
      notes: null,
      expiresAtMs: null,
      ...request,
      id: id(),
      createdAtMs: Date.now(),
      hitCount: 0,
      enabled: true,
    };
    this.rules.push(rule);
    if (sessionOnly) this.sessionOnly.add(rule.id);
    this.enforce();
    return { ...rule };
  }
  /** Rules and settings also decide about open connections and pending prompts. */
  private enforce() {
    for (const r of this.rows) {
      const action = r.isActive ? this.enforced(this.verdict(r).action) : r.action;
      if (action === r.action) continue;
      r.action = action;
      if (action === 'block') {
        r.isActive = false;
        r.uploadBps = r.downloadBps = 0;
      }
      this.connections.emit({ ...r });
    }
    for (const p of this.pending.values()) if (!this.verdict(p).ask) this.pending.delete(p.promptId);
  }
  /** Session rules cannot be changed. */
  private saved(ruleId: string) {
    const rule = this.rules.find((r) => r.id === ruleId && !this.sessionOnly.has(ruleId));
    if (!rule) throw Error(`firewall rule ${ruleId} not found`);
    return rule;
  }
  toggleFirewallRule(ruleId: string, enabled: boolean) {
    const rule = this.saved(ruleId);
    rule.enabled = enabled;
    this.enforce();
    return { ...rule };
  }
  deleteFirewallRule(ruleId: string) {
    this.rules.splice(this.rules.indexOf(this.saved(ruleId)), 1);
    this.enforce();
  }
  applyQuickRule({ action, exePath, remoteIp }: QuickRuleRequest) {
    if (!exePath && !remoteIp) throw Error('neither a program nor an address is given');
    const quick = target({ exePath, remoteIp });
    const sameProgram = (t: FirewallRuleTarget) => t.exePath?.toLowerCase() === exePath?.toLowerCase();
    const isException = (t: FirewallRuleTarget) =>
      (!!t.exePath && !exePath) || (!remoteIp && narrowed(t));
    const sameScope = ({ target: t }: FirewallRule) =>
      sameProgram(t) &&
      sameNetwork(t, quick) &&
      !t.domain &&
      t.direction !== 'inbound' &&
      !isException(t);
    const meets = ({ target: t }: FirewallRule) =>
      t.direction !== 'inbound' &&
      (!t.exePath || !exePath || sameProgram(t)) &&
      (!remoteIp ||
        (covers(t, remoteIp) &&
          (!t.domain || routes.some((r) => r.domain === t.domain && r.remoteIp === remoteIp))));

    const opposite = this.rules.filter((r) => r.action !== action && r.action !== 'ask' && sameScope(r));
    const rival = this.strongest(
      (r) =>
        r.action !== action &&
        !opposite.includes(r) &&
        meets(r) &&
        (action === 'block' || !isException(r.target)),
    );
    let priority = defaultPriority;
    if (rival && this.weight(rival) > this.weight({ id: '', action, priority })) {
      if (rival.priority === 65535)
        throw Error(`the rule "${rival.name}" has the highest priority there is`);
      priority = rival.priority + 1;
    }
    for (const rule of opposite) rule.enabled = false;
    const earlier = this.rules.find(
      (r) =>
        r.action === action &&
        !this.sessionOnly.has(r.id) &&
        r.expiresAtMs === null &&
        !r.target.remotePort &&
        !r.target.protocol &&
        sameScope(r),
    );
    if (!earlier) {
      const subject = [exePath?.split(/[\\/]/).at(-1), remoteIp].filter(Boolean).join(' · ');
      return this.createFirewallRule({
        name: verbs[action] + ' ' + subject,
        action,
        target: quick,
        priority,
      });
    }
    earlier.enabled = true;
    earlier.priority = Math.max(earlier.priority, priority);
    this.enforce();
    return { ...earlier };
  }
  listAnomalies(limit = 200, offset = 0, unacknowledgedOnly = false) {
    return this.alerts
      .filter((a) => !unacknowledgedOnly || !a.acknowledged)
      .slice(offset, offset + limit);
  }
  acknowledgeAnomaly(alertId: string) {
    this.alerts = this.alerts.map((a) => (a.id === alertId ? { ...a, acknowledged: true } : a));
  }
  simulateAnomaly(index = pick([0, 1, 2, 3, 4]), timestampMs = Date.now()) {
    const threshold = this.settings.uploadSpikeThresholdMbPerMin;
    const scenarios = [
      [
        8,
        'unsigned_app_network',
        'high',
        'Unsigned application detected',
        'An executable in the temporary folder attempted an outbound connection without a verified signature.',
      ],
      [
        0,
        'new_country_contacted',
        'low',
        'New destination country',
        'This browser contacted Switzerland for the first time in the retained history.',
      ],
      [
        7,
        'upload_spike',
        'medium',
        'Upload spike',
        `OneDrive sent ${threshold + 24} MB in one minute, exceeding the ${threshold} MB threshold.`,
      ],
      [
        6,
        'new_app_first_seen',
        'info',
        'First network access',
        'This executable has no previous network activity on record.',
      ],
      [
        8,
        'suspicious_port',
        'critical',
        'Unexpected port',
        'An unsigned updater repeatedly attempted to contact a new host on TCP port 8443.',
      ],
    ] as const;
    const [route, kind, severity, title, description] = scenarios[index];
    const { process, domain, remoteIp, geo } = routes[route];
    const alert: AnomalyAlert = {
      id: id(),
      kind,
      severity,
      title,
      description,
      timestampMs,
      appName: process.name,
      exePath: process.exePath,
      domain,
      remoteIp,
      countryCode: geo.countryCode,
      acknowledged: false,
    };
    this.alerts = [alert, ...this.alerts];
    this.anomalies.emit(alert);
    return alert;
  }
  listPendingPrompts() {
    return [...this.pending.values()];
  }
  private asked(route: (typeof routes)[number]) {
    return this.listPendingPrompts().some(
      (p) => p.process.exePath === route.process.exePath && p.remoteIp === route.remoteIp,
    );
  }
  private ask(route: (typeof routes)[number]) {
    const prompt = { ...route, promptId: id(), createdAtMs: Date.now() };
    this.pending.set(prompt.promptId, prompt);
    this.prompts.emit(prompt);
    return prompt;
  }
  simulateAsk(route?: (typeof routes)[number]) {
    // An answer has no effect on a program that a rule already covers.
    const unknown = routes.filter((r) => !this.verdict(r).rule && !this.asked(r));
    return this.ask(route ?? pick(unknown.length ? unknown : routes));
  }
  respondAskToConnect({ promptId, action, scope, remember }: AskToConnectDecision) {
    const p = this.pending.get(promptId);
    if (!p)
      throw ipcError(
        'PROMPT_NOT_FOUND',
        `ask-to-connect prompt ${promptId} not found or already resolved`,
      );
    this.pending.delete(promptId);
    if (action === 'ask') return null;
    const endpoint = scope === 'endpoint' && {
      domain: p.domain,
      remoteIp: p.domain ? null : p.remoteIp,
      remotePort: p.remotePort,
      protocol: p.protocol,
    };
    const rule = this.createFirewallRule(
      {
        name: verbs[action] + ' ' + p.process.name + (endpoint ? ' · ' + (p.domain ?? p.remoteIp) : ''),
        action,
        target: target({ exePath: p.process.exePath, ...endpoint }),
        // Not below the rule that asked, or the answer would never win.
        priority: Math.max(defaultPriority, this.verdict(p).rule?.priority ?? 0),
      },
      !remember,
    );
    return remember ? rule : null;
  }
  getSettings() {
    return { ...this.settings };
  }
  patchSettings(patch: AegisSettingsPatch, expectedVersion: number) {
    if (expectedVersion !== this.settings.settingsVersion)
      throw ipcError('SETTINGS_CONFLICT', 'the settings have been changed elsewhere in the meantime');
    this.settings = { ...this.settings, ...patch, settingsVersion: expectedVersion + 1 };
    this.enforce();
    this.settingsChanges.emit(this.getSettings());
    return this.getSettings();
  }
}
