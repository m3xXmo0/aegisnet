// @vitest-environment jsdom
import { act, cleanup, renderHook } from '@testing-library/react';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { aegisApi as api } from './api/client';
import { routes } from './api/fixtures';
import { MockEngine } from './api/mockEngine';
import { target } from './api/rules';
import { connectionBatch, useDashboard } from './dashboard';
import type { AnomalyAlert, AskToConnectPrompt } from './types/ipc';

let engine: MockEngine;
beforeEach(() => {
  vi.useFakeTimers();
  engine = new MockEngine();
  vi.spyOn(api, 'onThroughputTick').mockImplementation(async (cb) => engine.ticks.subscribe(cb));
  vi.spyOn(api, 'onConnectionUpsert').mockImplementation(async (cb) => engine.connections.subscribe(cb));
  vi.spyOn(api, 'onAnomalyAlert').mockImplementation(async (cb) => engine.anomalies.subscribe(cb));
  vi.spyOn(api, 'onAskToConnect').mockImplementation(async (cb) => engine.prompts.subscribe(cb));
  vi.spyOn(api, 'listPendingPrompts').mockImplementation(async () => engine.listPendingPrompts());
  vi.spyOn(api, 'onSettingsChanged').mockImplementation(async (cb) =>
    engine.settingsChanges.subscribe(cb),
  );
  vi.spyOn(api, 'patchSettings').mockImplementation(async (p, version) =>
    engine.patchSettings(p, version),
  );
  vi.spyOn(api, 'getOverview').mockImplementation(async (range) => engine.getOverview(range));
  vi.spyOn(api, 'getConnections').mockImplementation(async (q) => engine.getConnections(q));
  vi.spyOn(api, 'listAnomalies').mockImplementation(async (...args) => engine.listAnomalies(...args));
  vi.spyOn(api, 'getSettings').mockImplementation(async () => engine.getSettings());
  vi.spyOn(api, 'getGeoNodes').mockResolvedValue([]);
});
afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
  vi.useRealTimers();
});

async function dashboard() {
  const { result } = renderHook(useDashboard);
  await act(async () => {});
  return result;
}

it('patches telemetry by timestamp and id without making per-event reads', async () => {
  const d = await dashboard();
  const before = engine.getOverview('15m');
  const tick = {
    timestampMs: Date.now() + 1000,
    downloadBps: 101,
    uploadBps: 77,
    activeConnections: 5,
    blockedCount: 6,
  };
  await act(async () => {
    engine.ticks.emit(tick);
    engine.ticks.emit({ ...tick, downloadBps: 120 });
    engine.ticks.emit({ ...tick, timestampMs: tick.timestampMs - 500 });
    const alert = engine.simulateAnomaly(0);
    engine.anomalies.emit(alert);
    await vi.advanceTimersByTimeAsync(1000);
  });
  const data = d.current.data;
  expect(data?.overview).toMatchObject({
    currentDownloadBps: 120,
    currentUploadBps: 77,
    activeConnections: 5,
    blockedConnections: before.blockedConnections + 6,
    unreadAnomalies: before.unreadAnomalies + 1,
  });
  expect(data?.overview.series).toHaveLength(before.series.length);
  expect(data?.overview.series.at(-1)?.timestampMs).toBe(tick.timestampMs);
  expect(data?.alerts).toHaveLength(4);
  for (const read of [api.getOverview, api.getConnections, api.listAnomalies, api.getSettings]) {
    expect(read).toHaveBeenCalledTimes(1);
  }
  await act(() => vi.advanceTimersByTimeAsync(9000));
  expect(api.getConnections).toHaveBeenCalledTimes(2);
});

it('upserts within the loaded query and removes closed rows from active-only results', async () => {
  const d = await dashboard();
  const row = engine.getConnections({ activeOnly: true })[0];
  await act(async () =>
    d.current.navigate('Connections', '', {
      exePath: row.process.exePath,
      action: 'allow',
      activeOnly: true,
      limit: 1,
    }),
  );
  const latest = { ...row, id: 'new', lastSeenMs: Date.now() + 1000 };
  await act(async () => {
    engine.connections.emit(latest);
    engine.connections.emit({ ...latest, bytesSent: 42 });
    engine.connections.emit({ ...latest, id: 'blocked', action: 'block' });
    await vi.advanceTimersByTimeAsync(50);
  });
  expect(d.current.data?.rows).toEqual([{ ...latest, bytesSent: 42 }]);
  await act(async () => {
    engine.connections.emit({ ...latest, isActive: false });
    await vi.advanceTimersByTimeAsync(50);
  });
  expect(d.current.data?.rows).toEqual([]);
  expect(api.getGeoNodes).toHaveBeenCalledTimes(1);
  expect(api.onConnectionUpsert).toHaveBeenCalledTimes(1);
});

it('freezes reads and live telemetry while paused but keeps security prompts flowing', async () => {
  const d = await dashboard();
  const before = d.current.data;
  await act(async () => d.current.setPaused(true));
  await act(async () => {
    engine.tick();
    engine.simulateAnomaly();
    engine.simulateAsk();
    await vi.advanceTimersByTimeAsync(20000);
  });
  expect(d.current.queue).toHaveLength(1);
  expect(d.current.data).toEqual(before);
  expect(api.getConnections).toHaveBeenCalledTimes(1);
  await act(async () => d.current.setPaused(false));
  expect(d.current.data?.alerts).toHaveLength(4);
  expect(api.getConnections).toHaveBeenCalledTimes(2);
});

it('tells even in a paused view that the protection is gone', async () => {
  const d = await dashboard();
  await act(async () => d.current.setPaused(true));
  const before = d.current.data!;
  const lost = { enforcementStatus: 'unavailable', enforcementError: 'WFP session lost' } as const;
  vi.mocked(api.getOverview).mockImplementation(async (range) => ({
    ...engine.getOverview(range),
    totalBytesSent: -1,
    ...lost,
  }));
  await act(() => vi.advanceTimersByTimeAsync(10000));
  expect(d.current.data).toEqual({ ...before, overview: { ...before.overview, ...lost } });
});

it('shows settings changed in the tray at once, even in a paused view and before a slow snapshot', async () => {
  const d = await dashboard();
  await act(async () => d.current.setPaused(true));
  const old = engine.getSettings();
  let release!: (settings: typeof old) => void;
  vi.mocked(api.getSettings).mockReturnValueOnce(
    new Promise((resolve) => {
      release = resolve;
    }),
  );
  await act(async () => void engine.patchSettings({ firewallEnabled: false }, old.settingsVersion));
  const expected = { ...old, firewallEnabled: false, settingsVersion: old.settingsVersion + 1 };
  expect(d.current.data?.settings).toEqual(expected);
  await act(async () => release(old));
  expect(d.current.data?.settings).toEqual(expected);
  expect(d.current.data?.overview.enforcementStatus).toBe('disabled');
});

it('keeps settings from the tray that are newer than the answer to a change', async () => {
  const d = await dashboard();
  vi.mocked(api.getSettings).mockReturnValue(new Promise(() => {}));
  vi.mocked(api.patchSettings).mockImplementationOnce(async (patch, version) => {
    const answer = engine.patchSettings(patch, version);
    engine.patchSettings({ firewallEnabled: false }, answer.settingsVersion);
    return answer;
  });
  await act(async () => expect(await d.current.update({ askToConnectEnabled: true })).toBe(true));
  expect(d.current.data?.settings).toEqual(engine.getSettings());
});

it('rejects a change that is based on outdated settings, explains why and reloads them', async () => {
  vi.mocked(api.onSettingsChanged).mockResolvedValue(() => {});
  const d = await dashboard();
  const { settingsVersion } = engine.getSettings();
  engine.patchSettings({ firewallEnabled: false }, settingsVersion);
  await act(async () => expect(await d.current.update({ askToConnectEnabled: true })).toBe(false));
  expect(api.patchSettings).toHaveBeenLastCalledWith({ askToConnectEnabled: true }, settingsVersion);
  expect(d.current.toast).toMatch(/changed elsewhere/);
  expect(d.current.data?.settings.firewallEnabled).toBe(false);
  await act(async () => expect(await d.current.update({ askToConnectEnabled: true })).toBe(true));
  expect(engine.getSettings()).toMatchObject({ firewallEnabled: false, askToConnectEnabled: true });
  expect(d.current.data?.settings).toEqual(engine.getSettings());
});

it('reports invalid settings instead of showing them', async () => {
  const d = await dashboard();
  await act(async () => engine.settingsChanges.emit(null as never));
  expect(d.current.error).toMatch(/invalid settings/i);
  expect(d.current.data?.settings).toEqual(engine.getSettings());
});

/** Holds back the next list of pending prompts until it is called. */
function slowListing() {
  let answer!: (pending: AskToConnectPrompt[]) => void;
  vi.mocked(api.listPendingPrompts).mockReturnValueOnce(
    new Promise((resolve) => {
      answer = resolve;
    }),
  );
  return (pending: AskToConnectPrompt[]) => answer(pending);
}

it('asks about prompts raised before the page listened, and reads them only once it does', async () => {
  const early = engine.simulateAsk();
  let register!: () => void;
  vi.mocked(api.onAskToConnect).mockImplementationOnce(
    (cb) =>
      new Promise((resolve) => {
        register = () => resolve(engine.prompts.subscribe(cb));
      }),
  );
  const d = await dashboard();
  expect(api.listPendingPrompts).not.toHaveBeenCalled();
  await act(async () => register());
  expect(d.current.queue).toEqual([early]);
  expect(d.current.asking).toBe(true);
});

it('keeps prompts announced during a slow listing and shows repeated ones once', async () => {
  const answer = slowListing();
  const d = await dashboard();
  await act(async () => {
    const known = engine.simulateAsk(routes[0]);
    engine.simulateAsk(routes[9]);
    answer([known]);
  });
  expect(d.current.queue).toEqual(engine.listPendingPrompts());
  await act(async () => engine.listPendingPrompts().forEach(engine.prompts.emit));
  expect(d.current.queue).toEqual(engine.listPendingPrompts());
});

it('drops prompts that a rule or the tray has settled', async () => {
  engine.patchSettings({ askToConnectEnabled: true }, 0);
  const d = await dashboard();
  await act(async () => [0, 6].forEach((n) => engine.simulateAsk(routes[n])));
  expect(d.current.queue).toHaveLength(2);
  const rule = {
    name: 'Chrome',
    action: 'allow',
    target: target({ exePath: routes[0].process.exePath }),
  } as const;
  await act(async () => {
    await d.current.perform(async () => engine.createFirewallRule(rule), 'Saved');
  });
  expect(d.current.queue.map((p) => p.process.name)).toEqual(['ollama.exe']);
  await act(async () => void engine.patchSettings({ askToConnectEnabled: false }, 1));
  expect(d.current.queue).toEqual([]);
});

it('ignores a list of prompts that is older than the last answer', async () => {
  const prompt = engine.simulateAsk();
  const answer = slowListing();
  const d = await dashboard();
  const { promptId } = prompt;
  await act(async () => {
    const decision = { promptId, action: 'allow', scope: 'app', remember: false } as const;
    await d.current.perform(async () => engine.respondAskToConnect(decision), 'Saved');
  });
  await act(async () => answer([prompt]));
  expect(d.current.queue).toEqual([]);
});

it('tells if pending prompts cannot be read, and reads them again on retry', async () => {
  const prompt = engine.simulateAsk();
  vi.mocked(api.listPendingPrompts).mockRejectedValueOnce(new Error('Backend busy'));
  const d = await dashboard();
  expect(d.current.error).toContain('Backend busy');
  await act(async () => d.current.refresh());
  expect(d.current.error).toBe('');
  expect(d.current.queue).toEqual([prompt]);
});

it('preserves events received during a slow background refresh', async () => {
  const d = await dashboard();
  const rows = engine.getConnections();
  let resolve!: (value: typeof rows) => void;
  vi.mocked(api.getConnections).mockReturnValueOnce(
    new Promise((done) => {
      resolve = done;
    }),
  );
  await act(() => vi.advanceTimersByTimeAsync(10000));
  const row = { ...rows[0], id: 'during-refresh', lastSeenMs: Date.now() };
  await act(async () => {
    engine.connections.emit(row);
    engine.simulateAnomaly();
    await vi.advanceTimersByTimeAsync(50);
    resolve(rows);
  });
  expect(d.current.data?.rows[0]).toEqual(row);
  expect(d.current.data?.alerts).toHaveLength(4);
  expect(api.getOverview).toHaveBeenCalledTimes(2);
});

it('explains why a concurrent mutation cannot run', async () => {
  const d = await dashboard();
  const second = vi.fn();
  await act(async () => {
    void d.current.perform(() => new Promise(() => {}), 'Saving');
    expect(await d.current.perform(second, 'Saved')).toBe(false);
  });
  expect(second).not.toHaveBeenCalled();
  expect(d.current.toast).toMatch(/in progress/i);
});

it('preserves long-range history and counts blocks in while updating the live endpoint', async () => {
  const d = await dashboard();
  await act(async () => d.current.setRange('7d'));
  const before = engine.getOverview('7d');
  const sample = {
    timestampMs: Date.now() + 1000,
    downloadBps: 15,
    uploadBps: 30,
    activeConnections: 4,
    blockedCount: 2,
  };
  const latest = { ...sample, timestampMs: sample.timestampMs + 1000, blockedCount: 1 };
  // The last one is repeated, as it can happen while a snapshot loads.
  for (const value of [sample, latest, latest])
    await act(async () => {
      engine.ticks.emit(value);
      await vi.advanceTimersByTimeAsync(50);
    });
  const blockedCount = before.series.at(-1)!.blockedCount + 3;
  expect(d.current.data?.overview.series).toEqual([
    ...before.series.slice(0, -1),
    { ...latest, blockedCount },
  ]);
  expect(d.current.data?.overview.blockedConnections).toBe(before.blockedConnections + 3);
  expect(api.getOverview).toHaveBeenCalledTimes(2);
});

it('reads the connection log page by page, beyond 5,000 records and up to its end', async () => {
  const [row] = engine.getConnections();
  const log = Array.from({ length: 5600 }, (_, i) => ({
    ...row,
    id: 'r' + i,
    lastSeenMs: row.lastSeenMs - i,
  }));
  vi.mocked(api.getConnections).mockImplementation(async ({ limit = 0, offset = 0 }) =>
    log.slice(offset, offset + limit),
  );
  const d = await dashboard();
  await act(async () => d.current.navigate('Connections', '', { limit: 5500 }));
  expect(d.current.data?.rows).toEqual(log.slice(0, 5500));
  await act(async () => d.current.setFilter({ limit: 6000 }));
  expect(d.current.data?.rows).toEqual(log);
  const queries = vi.mocked(api.getConnections).mock.calls.map(([query]) => query);
  const last = queries.slice(-12);
  expect(last.map((q) => q.offset)).toEqual(last.map((_, i) => i * connectionBatch));
  expect(last.every((q) => q.limit === connectionBatch)).toBe(true);
});

it('neither loses nor repeats connections that new ones push to the next page', async () => {
  const [row] = engine.getConnections();
  let log = Array.from({ length: 1200 }, (_, i) => ({ ...row, id: 'r' + i }));
  vi.mocked(api.getConnections).mockImplementation(async ({ limit = 0, offset = 0 }) => {
    const page = log.slice(offset, offset + limit);
    log = [{ ...row, id: 'new' }, ...log];
    return page;
  });
  const d = await dashboard();
  log = log.filter((r) => r.id !== 'new');
  await act(async () => d.current.navigate('Connections', '', { limit: 1000 }));
  expect(d.current.data?.rows.map((r) => r.id)).toEqual(Array.from({ length: 1000 }, (_, i) => 'r' + i));
});

it('does not ask forever if the backend repeats itself', async () => {
  const rows = engine.getConnections().slice(0, connectionBatch);
  vi.mocked(api.getConnections).mockResolvedValue(rows);
  const d = await dashboard();
  await act(async () => d.current.navigate('Connections', '', { limit: 5000 }));
  expect(d.current.data?.rows).toEqual(rows);
  expect(api.getConnections).toHaveBeenCalledTimes(3);
});

it('finds unread alerts behind hundreds of read ones and keeps them while new ones arrive', async () => {
  for (let i = 0; i < 450; i++) engine.simulateAnomaly(0);
  for (const { id } of engine.listAnomalies(200)) engine.acknowledgeAnomaly(id);
  const unread = engine.listAnomalies(1000, 0, true);
  expect(unread).toHaveLength(253);
  const d = await dashboard();
  await act(async () => d.current.navigate('Anomalies'));
  expect(d.current.data?.alerts).toEqual(engine.listAnomalies(200));
  await act(async () => d.current.setAlertFilter({ unread: true, limit: 200 }));
  expect(d.current.data?.alerts).toEqual(unread.slice(0, 200));
  await act(async () => d.current.setAlertFilter({ unread: true, limit: 400 }));
  expect(d.current.data?.alerts).toEqual(unread);
  let latest!: AnomalyAlert;
  await act(async () => {
    vi.advanceTimersByTime(1000);
    latest = engine.simulateAnomaly(0);
    await vi.advanceTimersByTimeAsync(50);
  });
  expect(d.current.data?.alerts).toEqual([latest, ...unread]);
  // The feed on the other pages shows the latest alerts again.
  await act(async () => d.current.navigate('Overview'));
  expect(d.current.data?.alerts).toEqual(engine.listAnomalies(200));
});

it('discards stale navigation responses and avoids fetching unrelated tables', async () => {
  const d = await dashboard();
  let release!: () => void;
  vi.spyOn(api, 'getAppSummaries').mockReturnValueOnce(
    new Promise((resolve) => {
      release = () => resolve(engine.getAppSummaries('15m'));
    }),
  );
  vi.spyOn(api, 'listFirewallRules').mockResolvedValue(engine.listFirewallRules());
  await act(async () => d.current.navigate('Applications'));
  await act(async () => d.current.navigate('Firewall'));
  await act(async () => release());
  expect(d.current.data?.rules).toEqual(engine.listFirewallRules());
  expect(d.current.data?.apps).toEqual([]);
  expect(api.getConnections).toHaveBeenCalledTimes(1);
  expect(api.getGeoNodes).not.toHaveBeenCalled();
  expect(api.getAppSummaries).toHaveBeenCalledTimes(1);
  expect(api.listFirewallRules).toHaveBeenCalledTimes(1);
});

it('keeps listener errors visible after a successful read and retries the subscription', async () => {
  vi.mocked(api.onConnectionUpsert).mockRejectedValueOnce(new Error('Listener offline'));
  const d = await dashboard();
  expect(d.current.error).toContain('Listener offline');
  await act(async () => d.current.refresh());
  expect(d.current.error).toBe('');
  expect(api.onConnectionUpsert).toHaveBeenCalledTimes(2);
  const overview = d.current.data?.overview;
  await act(async () => {
    engine.ticks.emit({
      timestampMs: Date.now() + 1,
      downloadBps: NaN,
      uploadBps: 0,
      activeConnections: 0,
      blockedCount: 0,
    });
    await vi.advanceTimersByTimeAsync(50);
  });
  expect(d.current.error).toMatch(/invalid live telemetry/i);
  expect(d.current.data?.overview).toBe(overview);
});
