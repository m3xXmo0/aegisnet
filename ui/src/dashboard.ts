import { useEffect, useRef, useState } from 'react';
import { aegisApi as api } from './api/client';
import { target } from './api/rules';
import type { AegisSettings, AskToConnectPrompt, ConnectionQuery, TimeRange } from './types/ipc';

export const pages = [
  'Overview',
  'Applications',
  'Connections',
  'World Map',
  'Firewall',
  'Anomalies',
  'Settings',
] as const;
export type Page = (typeof pages)[number];
export const connectionBatch = 500;
async function snapshot(range: TimeRange, page: Page, filter: ConnectionQuery) {
  const [overview, settings, apps, rows, nodes, rules, alerts] = await Promise.all([
    api.getOverview(range),
    api.getSettings(),
    page === 'Applications' ? api.getAppSummaries(range) : [],
    (page === 'Applications' && filter.exePath) ||
    ['Connections', 'Overview', 'World Map'].includes(page)
      ? api.getConnections({
          range,
          limit: page === 'Overview' ? 250 : page === 'Connections' ? connectionBatch : 10000,
          ...filter,
        })
      : [],
    ['Connections', 'World Map'].includes(page) ? api.getGeoNodes(range) : [],
    page === 'Firewall' ? api.listFirewallRules() : [],
    api.listAnomalies(200),
  ]);
  return { overview, settings, apps, rows, nodes, rules, alerts };
}
type Data = Awaited<ReturnType<typeof snapshot>>;
export function useDashboard() {
  const [page, setPage] = useState<Page>('Overview');
  const [range, setRange] = useState<TimeRange>('15m');
  const [search, setSearch] = useState('');
  const [filter, setFilter] = useState<ConnectionQuery>({});
  const [paused, setPaused] = useState(false);
  const [data, setData] = useState<Data>();
  const [error, setError] = useState('');
  const [toast, setToast] = useState('');
  const [queue, setQueue] = useState<AskToConnectPrompt[]>([]);
  const [asking, setAsking] = useState(false);
  const [custom, setCustom] = useState<string>();
  const [revision, setRevision] = useState(0);
  const refresh = () => setRevision((n) => n + 1);
  const busy = useRef(false);
  const receive = useRef<() => void>(() => {});
  function navigate(next: Page, query = '', filters: ConnectionQuery = {}) {
    setSearch(query);
    setFilter(filters);
    setPage(next);
  }
  useEffect(() => {
    let disposed = false,
      running = false,
      dirty = false;
    async function load() {
      if (running) {
        dirty = true;
        return;
      }
      running = true;
      try {
        const next = await snapshot(range, page, filter);
        if (!disposed) {
          setData(next);
          setError('');
        }
      } catch (e) {
        if (!disposed) setError(String(e));
      } finally {
        running = false;
        if (dirty && !disposed) {
          dirty = false;
          void load();
        }
      }
    }
    void load();
    receive.current = () => {
      if (!paused && !disposed) void load();
    };
    return () => {
      disposed = true;
    };
  }, [range, page, filter, paused, revision]);

  // Keep the telemetry clock running across navigation and range changes.
  useEffect(() => {
    const subscriptions = [
      api.onThroughputTick(() => receive.current()),
      api.onAnomalyAlert(() => receive.current()),
      api.onAskToConnect((p) => {
        setQueue((old) => (old.some((item) => item.promptId === p.promptId) ? old : [...old, p]));
        setAsking(true);
      }),
    ];
    subscriptions.forEach((sub) => sub.catch((e) => setError(String(e))));
    return () => {
      subscriptions.forEach(
        (sub) =>
          void sub.then(
            (stop) => stop(),
            () => {},
          ),
      );
    };
  }, []);
  useEffect(() => {
    const timer = setTimeout(() => setToast(''), 3500);
    return () => clearTimeout(timer);
  }, [toast]);
  async function perform(task: () => Promise<unknown>, message: string) {
    if (busy.current) return false;
    busy.current = true;
    try {
      await task();
      setToast(message);
      refresh();
      return true;
    } catch (e) {
      setToast(String(e));
      return false;
    } finally {
      busy.current = false;
    }
  }
  function update(patch: Partial<AegisSettings>) {
    return perform(() => api.updateSettings({ ...data!.settings, ...patch }), 'Settings saved');
  }
  function quickRule(exePath: string | null, allow = false, remoteIp: string | null = null) {
    const action = allow ? 'allow' : 'block';
    const name = (allow ? 'Allow ' : 'Block ') + (remoteIp ?? exePath?.split('\\').at(-1));
    return perform(
      () => api.createFirewallRule({ name, action, target: target({ exePath, remoteIp }) }),
      name + ' · Rule created',
    );
  }
  const copy = async (value: string) => {
    try {
      await navigator.clipboard.writeText(value);
      setToast('Copied to clipboard');
    } catch {
      setToast('Clipboard unavailable. Select the text to copy it manually.');
    }
  };
  return {
    data,
    page,
    navigate,
    range,
    setRange,
    search,
    setSearch,
    filter,
    setFilter,
    paused,
    setPaused,
    error,
    refresh,
    toast,
    queue,
    setQueue,
    asking,
    setAsking,
    custom,
    setCustom,
    perform,
    update,
    quickRule,
    copy,
  };
}
export type Dashboard = ReturnType<typeof useDashboard> & { data: Data };
