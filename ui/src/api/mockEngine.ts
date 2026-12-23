import type {
  AegisSettings,
  AnomalyAlert,
  AppTrafficSummary,
  AskToConnectDecision,
  AskToConnectPrompt,
  ConnectionQuery,
  ConnectionRecord,
  CreateFirewallRuleRequest,
  FirewallRule,
  GeoMapNode,
  OverviewSnapshot,
  ThroughputSample,
  TimeRange,
} from '../types/ipc';
import { matches, total } from '../utils/format';
import { routes } from './fixtures';
import { applies, target } from './rules';

const day = 86400000;
export const durations = {
  '15m': 900000,
  '1h': 3600000,
  '24h': day,
  '7d': 7 * day,
  '30d': 30 * day,
  all: Infinity,
};
const defaults: AegisSettings = {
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
    Math.random() * 0.15
  );
}
export class MockEngine {
  private settings = { ...defaults };
  private rules: FirewallRule[] = [];
  private session: FirewallRule[] = [];
  private alerts: AnomalyAlert[] = [];
  private pending = new Map<string, AskToConnectPrompt>();
  private rows: ConnectionRecord[] = [];
  private samples: ThroughputSample[] = [];
  private elapsed = 0;
  readonly ticks = channel<ThroughputSample>();
  readonly connections = channel<ConnectionRecord>();
  readonly anomalies = channel<AnomalyAlert>();
  readonly prompts = channel<AskToConnectPrompt>();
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
  private historical(timestampMs: number): ThroughputSample {
    const t = timestampMs / 1000;
    return {
      timestampMs,
      downloadBps: Math.round(17000000 * wave(t)),
      uploadBps: Math.round(5000000 * wave(t * 1.3)),
      activeConnections: 40 + Math.floor(Math.random() * 30),
      blockedCount: Math.floor(Math.random() * 12),
    };
  }
  private policy(row: ConnectionRecord) {
    if (!this.settings.firewallEnabled) return 'allow';
    const rule = [...this.session, ...this.rules].find(
      (r) =>
        r.enabled && (r.expiresAtMs == null || r.expiresAtMs > Date.now()) && applies(r.target, row),
    );
    if (rule) {
      rule.hitCount++;
      return rule.action;
    }
    return this.settings.askToConnectEnabled ? 'ask' : this.settings.defaultOutboundAction;
  }
  private open(route: (typeof routes)[number], when: number) {
    const { weight, ...info } = route;
    const row: ConnectionRecord = {
      ...info,
      id: id(),
      direction: 'outbound',
      action: 'allow',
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
    row.action = this.policy(row);
    row.isActive = row.action === 'allow';
    this.rows.unshift(row);
    if (
      row.action === 'ask' &&
      ![...this.pending.values()].some(
        (p) =>
          p.process.exePath === route.process.exePath &&
          p.remoteIp === route.remoteIp &&
          p.remotePort === route.remotePort,
      )
    )
      this.ask(route);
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
      blockedCount: this.getConnections({ range: '15m', action: 'block' }).length,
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
      .filter(
        (r) =>
          r.lastSeenMs >= cutoff &&
          (!q.exePath || q.exePath === r.process.exePath) &&
          (!q.action || q.action === r.action) &&
          (!q.countryCode || q.countryCode === r.geo?.countryCode) &&
          (!q.activeOnly || r.isActive) &&
          (!q.search ||
            matches(
              q.search,
              r.process.name,
              r.process.exePath,
              r.domain,
              r.remoteIp,
              r.remotePort,
              r.geo?.city,
              r.geo?.countryName,
              r.protocol,
            )),
      )
      .sort((a, b) => b.lastSeenMs - a.lastSeenMs || b.firstSeenMs - a.firstSeenMs)
      .slice(offset, q.limit === undefined ? undefined : offset + q.limit)
      .map((r) => ({ ...r }));
  }
  getAppSummaries(range: TimeRange): AppTrafficSummary[] {
    return group(this.getConnections({ range }), (r) => r.process.exePath)
      .map((rows) => {
        const { process, lastSeenMs } = rows[0];
        const rule = [...this.session, ...this.rules].find(
          ({ target: t, enabled, expiresAtMs }) =>
            enabled &&
            (!expiresAtMs || expiresAtMs > Date.now()) &&
            t.exePath === process.exePath &&
            !t.domain &&
            !t.remoteIp &&
            !t.remoteCidr &&
            !t.protocol &&
            !t.remotePort &&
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
          firewallStatus: this.settings.firewallEnabled
            ? (rule?.action ?? this.settings.defaultOutboundAction)
            : ('allow' as const),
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
        : Array.from({ length: 150 }, (_, i) =>
            this.historical(Math.floor(latest.timestampMs / interval) * interval - (149 - i) * interval),
          ).concat(latest);
    const totals = bytes(rows);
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
      series,
      topApps: apps.slice(0, 6),
    };
  }
  listFirewallRules() {
    return this.rules.map((r) => ({ ...r }));
  }
  createFirewallRule(request: CreateFirewallRuleRequest) {
    const rule: FirewallRule = {
      priority: 100,
      notes: null,
      expiresAtMs: null,
      ...request,
      id: id(),
      createdAtMs: Date.now(),
      hitCount: 0,
      enabled: true,
    };
    this.rules.unshift(rule);
    this.rules.sort((a, b) => b.priority - a.priority);
    this.enforce();
    return { ...rule };
  }
  private enforce() {
    for (const r of this.rows) {
      if (r.isActive && this.policy(r) === 'block') {
        r.isActive = false;
        r.uploadBps = r.downloadBps = 0;
        this.connections.emit({ ...r });
      }
    }
  }
  toggleFirewallRule(ruleId: string, enabled: boolean) {
    const rule = this.rules.find((r) => r.id === ruleId);
    if (!rule) throw Error('Rule no longer exists');
    rule.enabled = enabled;
    this.enforce();
    return { ...rule };
  }
  deleteFirewallRule(ruleId: string) {
    this.rules = this.rules.filter((r) => r.id !== ruleId);
    this.enforce();
  }
  listAnomalies(limit = 200) {
    return this.alerts.slice(0, limit);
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
    this.alerts = [alert, ...this.alerts].slice(0, 200);
    this.anomalies.emit(alert);
    return alert;
  }
  private ask(route: (typeof routes)[number]) {
    const prompt = { ...route, promptId: id(), createdAtMs: Date.now() };
    this.pending.set(prompt.promptId, prompt);
    this.prompts.emit(prompt);
    return prompt;
  }
  simulateAsk() {
    return this.ask(pick([routes[8], routes[6], routes[7]]));
  }
  respondAskToConnect(d: AskToConnectDecision) {
    const p = this.pending.get(d.promptId);
    if (!p) throw Error('Prompt already resolved');
    this.pending.delete(d.promptId);
    const fields =
      d.scope === 'app' ? {} : { remoteIp: p.remoteIp, remotePort: p.remotePort, protocol: p.protocol };
    const request = {
      name: d.action + ' ' + p.process.name + (d.scope === 'app' ? '' : ' · ' + p.remoteIp),
      action: d.action,
      target: target({ exePath: p.process.exePath, ...fields }),
    };
    const rule = this.createFirewallRule(request);
    if (!d.remember) {
      this.rules = this.rules.filter((r) => r.id !== rule.id);
      this.session.unshift(rule);
    }
    this.rows = this.rows.map((r) =>
      r.action === 'ask' && applies(rule.target, r)
        ? { ...r, action: d.action, isActive: d.action === 'allow' }
        : r,
    );
    return d.remember ? rule : null;
  }
  getSettings() {
    return { ...this.settings };
  }
  updateSettings(settings: AegisSettings) {
    this.settings = { ...settings };
    this.enforce();
    return this.getSettings();
  }
}
