import { describe, it, expect, vi, afterEach } from 'vitest';
import { MockEngine } from './mockEngine';
import { applies, target, validAddress } from './rules';
import { forensicPrompt } from '../AnomaliesPage';
afterEach(() => vi.useRealTimers());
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
    m.updateSettings({ ...m.getSettings(), firewallEnabled: false });
    expect(status()).toBe('allow');
    m.deleteFirewallRule(rule.id);
    expect(m.listFirewallRules().some((r) => r.id === rule.id)).toBe(false);
  });
  it('does not count policy refreshes as new rule hits', () => {
    const m = new MockEngine();
    const rules = m.listFirewallRules();
    m.updateSettings({ ...m.getSettings(), historyRetentionDays: 7 });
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
    const p = m.simulateAsk();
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
      remoteIp: p.remoteIp,
      remotePort: p.remotePort,
      protocol: p.protocol,
    });
    expect(() => m.respondAskToConnect(decision)).toThrow();
    const count = m.listFirewallRules().length;
    const next = m.simulateAsk();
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
