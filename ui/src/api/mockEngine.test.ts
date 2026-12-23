import { describe, it, expect, vi, afterEach } from 'vitest';
import { MockEngine } from './mockEngine';
import { routes } from './fixtures';
import { applies, target, validAddress } from './rules';
import { forensicPrompt } from '../AnomaliesPage';
import type {
  AegisSettingsPatch,
  CreateFirewallRuleRequest,
  FirewallRuleTarget,
  IpcError,
  QuickRuleRequest,
  RuleAction,
} from '../types/ipc';
afterEach(() => {
  vi.restoreAllMocks();
  vi.useRealTimers();
});
const change = (m: MockEngine, patch: AegisSettingsPatch) =>
  m.patchSettings(patch, m.getSettings().settingsVersion);
function codeOf(run: () => unknown) {
  try {
    run();
  } catch (e) {
    return (e as IpcError).code;
  }
}
describe('mock state', () => {
  it('emits live rows and consistent one-second telemetry', () => {
    vi.useFakeTimers();
    const m = new MockEngine(),
      tick = vi.fn(),
      row = vi.fn();
    const stop = m.ticks.subscribe(tick);
    m.connections.subscribe(row);
    vi.advanceTimersByTime(1000);
    m.tick();
    const latest = m.getOverview('15m').series.at(-1)!;
    expect(tick).toHaveBeenCalledWith(latest);
    expect(latest.timestampMs).toBe(Date.now());
    expect(row).toHaveBeenCalled();
    expect(m.getConnections({ activeOnly: true }).length).toBe(latest.activeConnections);
    expect(m.getAppSummaries('15m').reduce((n, a) => n + a.currentDownloadBps, 0)).toBe(
      latest.downloadBps,
    );
    stop();
    m.tick();
    expect(tick).toHaveBeenCalledTimes(1);
  });
  it('keeps past samples stable across refreshes', () => {
    const m = new MockEngine();
    const before = m.getOverview('7d').series[0];
    expect(m.getOverview('7d').series[0]).toEqual(before);
  });
  it('applies scoped block rules, toggles, settings, and deletion', () => {
    const m = new MockEngine();
    const app = m.getAppSummaries('all').find((a) => a.name === 'chrome.exe')!;
    const status = () => m.getAppSummaries('all').find((a) => a.exePath === app.exePath)!.firewallStatus;
    const rule = m.createFirewallRule({
      name: 'Test',
      action: 'block',
      target: target({ exePath: app.exePath }),
    });
    expect(status()).toBe('block');
    expect(m.getConnections({ activeOnly: true, exePath: app.exePath })).toHaveLength(0);
    expect(m.toggleFirewallRule(rule.id, false).enabled).toBe(false);
    expect(status()).toBe('allow');
    m.toggleFirewallRule(rule.id, true);
    change(m, { firewallEnabled: false });
    expect(status()).toBe('allow');
    m.deleteFirewallRule(rule.id);
    expect(m.listFirewallRules().some((r) => r.id === rule.id)).toBe(false);
  });
  it('does not count policy refreshes as new rule hits', () => {
    const m = new MockEngine();
    const rules = m.listFirewallRules();
    change(m, { historyRetentionDays: 7 });
    expect(m.listFirewallRules().map((r) => r.hitCount)).toEqual(rules.map((r) => r.hitCount));
  });
  it('acknowledges the correct alert and exports structured evidence', () => {
    const m = new MockEngine(),
      listener = vi.fn();
    m.anomalies.subscribe(listener);
    const alert = m.simulateAnomaly(0);
    expect(listener).toHaveBeenCalledWith(alert);
    const before = m.getOverview('15m').unreadAnomalies;
    m.acknowledgeAnomaly(alert.id);
    expect(m.listAnomalies(1)[0].acknowledged).toBe(true);
    expect(m.getOverview('15m').unreadAnomalies).toBe(before - 1);
    const prompt = forensicPrompt(alert);
    for (const value of [
      alert.appName,
      alert.domain!,
      alert.remoteIp!,
      new Date(alert.timestampMs).toISOString(),
    ])
      expect(prompt).toContain(value);
  });
  it('remembers endpoint decisions, rejects replay and keeps temporary decisions out of saved rules', () => {
    const m = new MockEngine(),
      listener = vi.fn();
    m.prompts.subscribe(listener);
    const p = m.simulateAsk(routes[6]);
    expect(listener).toHaveBeenCalledWith(p);
    const decision = {
      promptId: p.promptId,
      scope: 'endpoint',
      action: 'block',
      remember: true,
    } as const;
    const rule = m.respondAskToConnect(decision)!;
    expect(rule.target).toMatchObject({
      exePath: p.process.exePath,
      domain: p.domain,
      remoteIp: null,
      remotePort: p.remotePort,
      protocol: p.protocol,
    });
    expect(codeOf(() => m.respondAskToConnect(decision))).toBe('PROMPT_NOT_FOUND');
    const unresolved = { ...decision, promptId: m.simulateAsk(routes[11]).promptId };
    expect(m.respondAskToConnect(unresolved)?.target).toMatchObject({
      domain: null,
      remoteIp: '1.1.1.1',
    });
    const count = m.listFirewallRules().length;
    const next = m.simulateAsk(routes[7]);
    expect(
      m.respondAskToConnect({ promptId: next.promptId, scope: 'app', action: 'allow', remember: false }),
    ).toBeNull();
    expect(m.listFirewallRules()).toHaveLength(count);
    expect(
      m.getAppSummaries('all').find((a) => a.exePath === next.process.exePath)?.firewallStatus,
    ).toBe('allow');
  });
  it('combines history filters and paginates results', () => {
    const m = new MockEngine();
    const q = { search: 'STEAM', countryCode: 'JP', action: 'allow', range: 'all' } as const;
    const rows = m.getConnections(q);
    expect(rows.length).toBeGreaterThan(3);
    expect(rows.every((r) => r.geo?.city === 'Tokyo' && r.process.name === 'steam.exe')).toBe(true);
    expect(m.getConnections({ ...q, limit: 2, offset: 1 })).toEqual(rows.slice(1, 3));
    expect(m.getConnections({ range: '15m' }).length).toBeLessThan(m.getConnections().length);
  });
});
describe('settings and history', () => {
  it('changes only the given settings, announces them and rejects outdated versions', () => {
    const m = new MockEngine(),
      changed = vi.fn();
    m.settingsChanges.subscribe(changed);
    const before = m.getSettings();
    const after = m.patchSettings({ firewallEnabled: false }, before.settingsVersion);
    expect(after).toEqual({
      ...before,
      firewallEnabled: false,
      settingsVersion: before.settingsVersion + 1,
    });
    expect(changed).toHaveBeenCalledExactlyOnceWith(after);
    const outdated = () => m.patchSettings({ askToConnectEnabled: true }, before.settingsVersion);
    expect(codeOf(outdated)).toBe('SETTINGS_CONFLICT');
    expect(m.getSettings()).toEqual(after);
  });
  it('pages through all alerts and finds unread ones behind hundreds of read ones', () => {
    const m = new MockEngine();
    const oldest = m.listAnomalies().at(-1)!;
    for (let i = 0; i < 250; i++) m.acknowledgeAnomaly(m.simulateAnomaly(0).id);
    expect(m.listAnomalies()).toHaveLength(200);
    expect(m.listAnomalies(200, 200)).toHaveLength(53);
    expect(m.listAnomalies(200, 200).at(-1)).toEqual(oldest);
    expect(m.listAnomalies(200, 0, true)).toHaveLength(3);
    expect(m.listAnomalies(200, 2, true)).toEqual([oldest]);
  });
  it('counts the blocks of each interval, which add up to the total', () => {
    vi.useFakeTimers();
    const m = new MockEngine();
    const sum = (series: { blockedCount: number }[]) => series.reduce((n, s) => n + s.blockedCount, 0);
    const live = m.getOverview('15m');
    expect(live.blockedConnections).toBeGreaterThan(0);
    expect(sum(live.series)).toBe(live.blockedConnections);
    for (const range of ['1h', '7d'] as const) {
      const { series } = m.getOverview(range);
      const blocked = m.getConnections({ action: 'block' });
      const covered = blocked.filter((r) => r.firstSeenMs >= series[0].timestampMs);
      expect(sum(series), range).toBe(covered.length);
    }
    // Always picks the updater, which is blocked from the start.
    vi.spyOn(Math, 'random').mockReturnValue(0.5);
    const counts: number[] = [];
    m.ticks.subscribe((sample) => counts.push(sample.blockedCount));
    for (let i = 0; i < 3; i++) {
      vi.advanceTimersByTime(1000);
      m.tick();
    }
    expect(counts).toEqual([1, 1, 1]);
  });
});
// Ports of the tests in crates/aegis-firewall/src/tests.rs and crates/aegis-storage/src/tests.rs.
describe('decisions like the backend', () => {
  // Two destinations of chrome.exe.
  const [here, elsewhere] = [routes[0], routes[9]];
  const app = here.process.exePath;
  /** Asks about every program, because there are no rules. */
  function start(elevated = true) {
    const m = new MockEngine(elevated);
    m.listFirewallRules().forEach((rule) => m.deleteFirewallRule(rule.id));
    change(m, { askToConnectEnabled: true });
    return m;
  }
  function add(
    m: MockEngine,
    action: RuleAction,
    fields: Partial<FirewallRuleTarget>,
    rest: Partial<CreateFirewallRuleRequest> = {},
  ) {
    return m.createFirewallRule({ name: action, action, target: target(fields), ...rest });
  }
  function answer(
    m: MockEngine,
    action: RuleAction,
    scope: 'app' | 'endpoint' = 'app',
    remember = false,
  ) {
    const { promptId } = m.simulateAsk(here);
    return m.respondAskToConnect({ promptId, action, scope, remember });
  }
  function quick(m: MockEngine, action: QuickRuleRequest['action'], byApp: boolean, byIp: boolean) {
    const [exePath, remoteIp] = [byApp ? app : null, byIp ? here.remoteIp : null];
    return m.applyQuickRule({ action, exePath, remoteIp });
  }
  const verdicts = (m: MockEngine) => [here, elsewhere].map((flow) => m.verdict(flow).action);
  const enabled = (m: MockEngine) => m.listFirewallRules().filter((rule) => rule.enabled);

  it('ranks by priority, then block before allow, saved before temporary and ask last', () => {
    for (const [saved, temporary, winner] of [
      [[], undefined, 'ask'],
      [
        [
          ['block', 100],
          ['allow', 100],
        ],
        undefined,
        'block',
      ],
      [
        [
          ['allow', 100],
          ['block', 100],
        ],
        undefined,
        'block',
      ],
      [
        [
          ['block', 100],
          ['allow', 101],
        ],
        undefined,
        'allow',
      ],
      [
        [
          ['allow', 101],
          ['block', 100],
        ],
        undefined,
        'allow',
      ],
      [
        [
          ['allow', 100],
          ['ask', 100],
        ],
        undefined,
        'allow',
      ],
      [
        [
          ['block', 100],
          ['ask', 100],
        ],
        undefined,
        'block',
      ],
      [
        [
          ['allow', 100],
          ['ask', 101],
        ],
        undefined,
        'ask',
      ],
      [[], 'block', 'block'],
      [[['allow', 100]], 'block', 'allow'],
      [[['allow', 99]], 'block', 'block'],
      [[['ask', 100]], 'allow', 'allow'],
    ] as [[RuleAction, number][], RuleAction?, RuleAction?][]) {
      const m = start();
      for (const [action, priority] of saved) add(m, action, { exePath: app }, { priority });
      if (temporary) answer(m, temporary);
      const why = JSON.stringify([saved, temporary]);
      expect(verdicts(m), why).toEqual([winner, winner]);
      const status = m.getAppSummaries('all').find((a) => a.exePath === app)?.firewallStatus;
      expect(status, why).toBe(winner);
    }
  });
  it('counts the hit for the latest of several equal rules and ignores expired ones', () => {
    const m = start();
    add(m, 'block', { exePath: app });
    const latest = add(m, 'block', { exePath: app });
    add(m, 'allow', { exePath: app }, { priority: 900, expiresAtMs: Date.now() });
    expect(m.verdict(here)).toMatchObject({ action: 'block', rule: { id: latest.id } });
  });
  it('lists rules by priority, the oldest first', () => {
    const m = start();
    for (const priority of [1, 5, 5, 9])
      add(m, 'allow', { exePath: app }, { name: 'p' + priority, priority });
    const [top, first, second, last] = m.listFirewallRules();
    expect([top.priority, first.priority, second.priority, last.priority]).toEqual([9, 5, 5, 1]);
    const again = add(m, 'allow', { exePath: app }, { name: 'newest', priority: 5 });
    expect(m.listFirewallRules()[3].id).toBe(again.id);
  });
  it('keeps name resolution open and asks about the rest if everything is blocked by default', () => {
    const m = start();
    change(m, { defaultOutboundAction: 'block' });
    expect(m.verdict(here)).toMatchObject({ action: 'block', ask: true });
    expect(m.verdict(routes[11])).toMatchObject({ action: 'allow', ask: false });
    change(m, { askToConnectEnabled: false });
    expect(m.verdict(here)).toMatchObject({ action: 'block', ask: false });
    change(m, { defaultOutboundAction: 'ask' });
    expect(m.verdict(here)).toMatchObject({ action: 'ask', ask: true });
    change(m, { firewallEnabled: false });
    expect(m.verdict(here)).toMatchObject({ action: 'allow', ask: false });
  });
  it('claims no blocks that Windows does not enforce', () => {
    for (const elevated of [true, false]) {
      const m = start(elevated);
      add(m, 'block', { exePath: app });
      const open = m.getConnections({ activeOnly: true, exePath: app });
      const { enforcementStatus } = m.getOverview('15m');
      expect(enforcementStatus).toBe(elevated ? 'active' : 'not_elevated');
      expect(open.length > 0).toBe(!elevated);
      expect(open.every((r) => r.action === 'allow')).toBe(true);
    }
  });
  it('reports expired rules as skipped while the firewall is active', () => {
    const m = start();
    const old = add(m, 'block', { exePath: app }, { name: 'Old', expiresAtMs: Date.now() });
    add(m, 'block', { exePath: app }, { expiresAtMs: Date.now() + 60000 });
    m.toggleFirewallRule(add(m, 'block', {}, { expiresAtMs: 1 }).id, false);
    expect(m.getOverview('15m').skippedRules).toEqual([
      { id: old.id, name: 'Old', reason: 'the rule has expired' },
    ]);
    change(m, { firewallEnabled: false });
    expect(m.getOverview('15m')).toMatchObject({ enforcementStatus: 'disabled', skippedRules: [] });
  });
  it('drops prompts that a rule or the settings have settled', () => {
    const m = start();
    m.simulateAsk(here);
    m.simulateAsk(elsewhere);
    add(m, 'allow', { remoteIp: here.remoteIp });
    expect(m.listPendingPrompts().map((p) => p.remoteIp)).toEqual([elsewhere.remoteIp]);
    change(m, { firewallEnabled: false });
    expect(m.listPendingPrompts()).toEqual([]);
  });
  it('lets an answer win against the rule that asked, and a dismissal create none', () => {
    const m = start();
    add(m, 'ask', { exePath: app }, { priority: 65535 });
    expect(answer(m, 'ask', 'app', true)).toBeNull();
    expect(m.listPendingPrompts()).toEqual([]);
    expect(m.listFirewallRules()).toHaveLength(1);
    expect(answer(m, 'allow')).toBeNull();
    expect(verdicts(m)).toEqual(['allow', 'allow']);
  });
  it('raises one prompt per unknown endpoint and none for a covered program', () => {
    const m = start();
    // Always picks the updater.
    vi.spyOn(Math, 'random').mockReturnValue(0.5);
    m.tick();
    m.tick();
    expect(m.listPendingPrompts()).toHaveLength(1);
    expect(m.getConnections({ limit: 1 })[0]).toMatchObject({ action: 'ask', isActive: true });
    add(m, 'block', { exePath: routes[8].process.exePath });
    m.tick();
    expect(m.listPendingPrompts()).toEqual([]);
    expect(m.simulateAsk().process.exePath).not.toBe(routes[8].process.exePath);
  });

  it('switches quick rules back and forth without piling up', () => {
    for (const [byApp, byIp] of [
      [true, false],
      [false, true],
      [true, true],
    ]) {
      const m = start();
      for (let i = 0; i < 3; i++)
        for (const action of ['block', 'allow', 'allow'] as const) {
          const rule = quick(m, action, byApp, byIp);
          expect(verdicts(m)[0]).toBe(action);
          expect(enabled(m)).toEqual([rule]);
        }
      expect(m.listFirewallRules().map((r) => r.priority)).toEqual([100, 100]);
    }
  });
  it('names quick rules like answers', () => {
    const m = start();
    const name = (byApp: boolean, byIp: boolean) => quick(m, 'block', byApp, byIp).name;
    expect(name(true, false)).toBe('Block chrome.exe');
    expect(name(false, true)).toBe('Block 142.250.185.68');
    expect(name(true, true)).toBe('Block chrome.exe · 142.250.185.68');
    expect(answer(start(), 'allow', 'app', true)?.name).toBe('Allow chrome.exe');
    expect(answer(start(), 'block', 'endpoint', true)?.name).toBe('Block chrome.exe · www.google.com');
  });
  it('switches off every block of the same scope for a quick allow', () => {
    const m = start();
    const bothWays = add(m, 'block', { exePath: app.toUpperCase(), direction: null }, { priority: 900 });
    const inbound = add(m, 'block', { exePath: app, direction: 'inbound' });
    const allow = quick(m, 'allow', true, false);
    expect(verdicts(m)).toEqual(['allow', 'allow']);
    expect(enabled(m).map((r) => r.id)).toEqual([inbound.id, allow.id]);
    expect(quick(m, 'block', true, false)).toMatchObject({ id: bothWays.id, priority: 900 });
    expect(verdicts(m)).toEqual(['block', 'block']);
  });
  it('reuses only saved rules that say exactly the same', () => {
    const fields = { exePath: app, remoteIp: here.remoteIp };
    for (const [narrower, rest] of [
      [fields, { expiresAtMs: Date.now() + 60000 }],
      [{ ...fields, remotePort: 443 }, {}],
      [{ ...fields, protocol: 'udp' }, {}],
      [{ ...fields, domain: here.domain }, {}],
    ] as const) {
      const m = start();
      const similar = add(m, 'block', narrower, rest);
      expect(quick(m, 'block', true, true).id).not.toBe(similar.id);
    }
    const m = start();
    answer(m, 'allow');
    quick(m, 'allow', true, false);
    expect(m.listFirewallRules()).toHaveLength(1);
  });
  it('overrides an earlier answer for the endpoint', () => {
    for (const remember of [true, false]) {
      const m = start();
      answer(m, 'block', 'endpoint', remember);
      expect(verdicts(m)).toEqual(['block', 'ask']);
      quick(m, 'allow', true, true);
      expect(verdicts(m)).toEqual(['allow', 'ask']);
    }
  });
  it('makes a quick allow an exception from broader rules', () => {
    for (const [action, fields, priority, other] of [
      ['block', { exePath: app }, 100, 'block'],
      ['ask', { exePath: app }, 500, 'ask'],
      ['block', { remoteCidr: '142.250.0.0/16' }, 500, 'ask'],
      ['block', { domain: here.domain }, 100, 'ask'],
    ] as const) {
      const m = start();
      const broader = add(m, action, fields, { priority });
      const allow = quick(m, 'allow', true, true);
      expect(verdicts(m)).toEqual(['allow', other]);
      expect(allow.priority).toBe(broader.priority + 1);
      expect(enabled(m)).toHaveLength(2);
    }
  });
  it('keeps narrower blocks of a program that is allowed', () => {
    const m = start();
    quick(m, 'block', true, true);
    quick(m, 'allow', true, false);
    expect(verdicts(m)).toEqual(['block', 'allow']);
  });
  it('leaves no way around a quick block', () => {
    const m = start();
    quick(m, 'block', true, false);
    const exception = quick(m, 'allow', true, true);
    expect(verdicts(m)).toEqual(['allow', 'block']);
    quick(m, 'block', true, false);
    expect(verdicts(m)).toEqual(['block', 'block']);
    expect(quick(m, 'allow', true, true).id).toBe(exception.id);
    expect(verdicts(m)).toEqual(['allow', 'block']);
  });
  it('rejects quick rules without a target or without a chance', () => {
    const m = start();
    expect(() => quick(m, 'block', false, false)).toThrow(/neither a program nor an address/);
    add(m, 'block', { exePath: app }, { name: 'Top', priority: 65535 });
    expect(() => quick(m, 'allow', true, true)).toThrow(/"Top" has the highest priority/);
    expect(m.listFirewallRules()).toHaveLength(1);
  });
  it('rejects changes to rules that do not exist', () => {
    const m = start();
    const { id } = add(m, 'block', { exePath: app });
    m.deleteFirewallRule(id);
    expect(() => m.deleteFirewallRule(id)).toThrow(/not found/);
    expect(() => m.toggleFirewallRule(id, true)).toThrow(/not found/);
  });
});
describe('rule matching', () => {
  it.each(['999.0.0.1', '1.2.3', '1.1.1.1/33', '1.1.1.1/', '::/129', 'host', '1.2.3.4/1/1'])(
    'rejects %s',
    (value) => expect(validAddress(value)).toBe(false),
  );
  it('matches IPv4, IPv6 and compound targets', () => {
    const r = new MockEngine().getConnections({ search: '1.1.1.1' })[0];
    expect(validAddress('1.1.1.0/24')).toBe(true);
    expect(validAddress('2001:db8::/32')).toBe(true);
    expect(applies(target({ remoteCidr: '1.1.1.0/24', remotePort: 53, protocol: 'udp' }), r)).toBe(true);
    expect(applies(target({ remoteIp: '1.1.1.1', protocol: 'tcp' }), r)).toBe(false);
    expect(applies(target({ remoteCidr: '2001:db8::/32' }), r)).toBe(false);
    expect(applies(target({ remoteCidr: '2001:db8::/32' }), { ...r, remoteIp: '2001:db8::1' })).toBe(
      true,
    );
  });
});
