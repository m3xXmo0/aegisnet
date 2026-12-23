// @vitest-environment jsdom
import { act, cleanup, renderHook } from '@testing-library/react';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { aegisApi as api } from './api/client';
import { MockEngine } from './api/mockEngine';
import { useDashboard } from './dashboard';

let engine: MockEngine;
beforeEach(() => {
  vi.useFakeTimers();
  engine = new MockEngine();
  vi.spyOn(api, 'onThroughputTick').mockImplementation(async (cb) => engine.ticks.subscribe(cb));
  vi.spyOn(api, 'onConnectionUpsert').mockImplementation(async (cb) => engine.connections.subscribe(cb));
  vi.spyOn(api, 'onAnomalyAlert').mockImplementation(async (cb) => engine.anomalies.subscribe(cb));
  vi.spyOn(api, 'onAskToConnect').mockImplementation(async (cb) => engine.prompts.subscribe(cb));
  vi.spyOn(api, 'getOverview').mockImplementation(async (range) => engine.getOverview(range));
  vi.spyOn(api, 'getConnections').mockImplementation(async (q) => engine.getConnections(q));
  vi.spyOn(api, 'listAnomalies').mockImplementation(async () => engine.listAnomalies());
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
    blockedConnections: 6,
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
  expect(d.current.data).toBe(before);
  expect(api.getOverview).toHaveBeenCalledTimes(1);
  await act(async () => d.current.setPaused(false));
  expect(d.current.data?.alerts).toHaveLength(4);
  expect(api.getOverview).toHaveBeenCalledTimes(2);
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

it('preserves long-range history and blocked totals while updating the live endpoint', async () => {
  const d = await dashboard();
  await act(async () => d.current.setRange('7d'));
  const before = engine.getOverview('7d');
  const sample = {
    timestampMs: Date.now() + 1000,
    downloadBps: 15,
    uploadBps: 30,
    activeConnections: 4,
    blockedCount: 0,
  };
  await act(async () => {
    engine.ticks.emit(sample);
    await vi.advanceTimersByTimeAsync(50);
  });
  expect(d.current.data?.overview.series).toEqual([...before.series.slice(0, -1), sample]);
  expect(d.current.data?.overview.blockedConnections).toBe(before.blockedConnections);
  expect(api.getOverview).toHaveBeenCalledTimes(2);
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
