import { it, vi, expect, afterEach } from 'vitest';
const { invoke, listen } = vi.hoisted(() => ({ invoke: vi.fn(), listen: vi.fn() }));
vi.mock('@tauri-apps/api/core', () => ({ invoke }));
vi.mock('@tauri-apps/api/event', () => ({ listen }));
afterEach(() => {
  vi.unstubAllGlobals();
  vi.resetModules();
  vi.clearAllMocks();
  vi.useRealTimers();
});
it('uses a single timer in the browser and stops after the last listener', async () => {
  vi.useFakeTimers();
  const { aegisApi: api } = await import('./client');
  const a = vi.fn(),
    b = vi.fn();
  const first = await api.onThroughputTick(a),
    second = await api.onThroughputTick(b);
  vi.advanceTimersByTime(1000);
  first();
  vi.advanceTimersByTime(1000);
  second();
  expect(a).toHaveBeenCalledTimes(1);
  expect(b).toHaveBeenCalledTimes(2);
  expect(vi.getTimerCount()).toBe(0);
  expect(invoke).not.toHaveBeenCalled();
});
it('routes scaffold reads and writes to one simulation while retaining elevation', async () => {
  vi.stubGlobal('window', { __TAURI_INTERNALS__: {} });
  invoke.mockResolvedValueOnce({ isMockMode: true, isElevated: false });
  const { aegisApi: api } = await import('./client');
  const [o, s] = await Promise.all([api.getOverview('15m'), api.getSettings()]);
  expect(o.isElevated).toBe(false);
  expect(o.series.length).toBeGreaterThan(0);
  await api.updateSettings({ ...s, firewallEnabled: false });
  expect((await api.getOverview('24h')).firewallEnabled).toBe(false);
  expect(invoke).toHaveBeenCalledTimes(1);
});
it('keeps live connections, decisions and listeners on Tauri', async () => {
  vi.stubGlobal('window', { __TAURI_INTERNALS__: {} });
  invoke.mockResolvedValueOnce({ isMockMode: false }).mockResolvedValueOnce([]);
  const { aegisApi: api } = await import('./client');
  await api.getConnections({ activeOnly: true });
  await api.acknowledgeAnomaly('alert');
  await api.onAskToConnect(vi.fn());
  expect(invoke).toHaveBeenCalledWith(
    'get_connections',
    expect.objectContaining({ query: { activeOnly: true } }),
  );
  expect(invoke).toHaveBeenCalledWith('acknowledge_anomaly', { alertId: 'alert' });
  expect(listen).toHaveBeenCalledWith('aegis://ask-to-connect', expect.any(Function));
});
it('keeps rejections of commands readable and their code available', async () => {
  vi.stubGlobal('window', { __TAURI_INTERNALS__: {} });
  invoke
    .mockResolvedValueOnce({ isMockMode: false })
    .mockRejectedValueOnce({ code: 'PROMPT_NOT_FOUND', message: 'already resolved' })
    .mockRejectedValueOnce('command not found');
  const { aegisApi: api } = await import('./client');
  const answer = { promptId: 'p', action: 'allow', remember: true, scope: 'app' } as const;
  const error = await api.respondAskToConnect(answer).catch((e) => e);
  expect(String(error)).toBe('Error: already resolved');
  expect(error.code).toBe('PROMPT_NOT_FOUND');
  await expect(api.getSettings()).rejects.toBe('command not found');
});
