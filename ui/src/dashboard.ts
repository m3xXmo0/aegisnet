import { useEffect, useRef, useState } from 'react';
import { aegisApi as api } from './api/client';
import { criticalProcess, target, validAddress } from './api/rules';
import { hasControls } from './utils/validation';
import { alertLimit, applyChanges, changes, collect, validEvent, type LiveEvent } from './telemetry';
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
function connectionQuery(range: TimeRange, page: Page, filter: ConnectionQuery) {
  if (
    !(page === 'Applications' && filter.exePath) &&
    !['Connections', 'Overview', 'World Map'].includes(page)
  )
    return;
  return {
    range,
    limit: page === 'Overview' ? 250 : page === 'Connections' ? connectionBatch : 10000,
    ...filter,
  };
}
async function snapshot(range: TimeRange, page: Page, query?: ConnectionQuery) {
  const [overview, settings, apps, rows, nodes, rules, alerts] = await Promise.all([
    api.getOverview(range),
    api.getSettings(),
    page === 'Applications' ? api.getAppSummaries(range) : [],
    query ? api.getConnections(query) : [],
    ['Connections', 'World Map'].includes(page) ? api.getGeoNodes(range) : [],
    page === 'Firewall' ? api.listFirewallRules() : [],
    api.listAnomalies(alertLimit),
  ]);
  return { overview, settings, apps, rows, nodes, rules, alerts };
}
type Data = Awaited<ReturnType<typeof snapshot>>;
export function useDashboard() {
  const [page, setPage] = useState<Page>('Overview');
  const [range, setRange] = useState<TimeRange>('15m');
  const [search, setSearch] = useState('');
  const [filter, setFilter] = useState<ConnectionQuery>({});
  const [paused, showPaused] = useState(false);
  const frozen = useRef(false);
  const [data, setData] = useState<Data>();
  const [error, setError] = useState('');
  const [streamError, setStreamError] = useState('');
  const [subscription, resubscribe] = useState(0);
  const [toast, setToast] = useState('');
  const [queue, setQueue] = useState<AskToConnectPrompt[]>([]);
  const [asking, setAsking] = useState(false);
  const [custom, setCustom] = useState<string>();
  const [confirmation, setConfirmation] = useState<{
    binary: string;
    decide: (confirmed: boolean) => void;
  }>();
  const [revision, setRevision] = useState(0);
  function refresh() {
    setRevision((n) => n + 1);
    if (streamError) resubscribe((n) => n + 1);
  }
  function setPaused(next: boolean) {
    frozen.current = next;
    showPaused(next);
    if (!next) refresh();
  }
  const busy = useRef(false);
  const receive = useRef<(event: LiveEvent) => void>(() => {});
  function navigate(next: Page, query = '', filters: ConnectionQuery = {}) {
    setSearch(query);
    setFilter(filters);
    setPage(next);
  }
  useEffect(() => {
    const query = connectionQuery(range, page, filter);
    let disposed = false;
    let replay: ReturnType<typeof changes> | undefined;
    let pending = changes();
    let timer: ReturnType<typeof setTimeout> | undefined;

    // Coalesce bursts by connection id. Replay concurrent events on top of a
    // slow snapshot so its response cannot roll the live view backwards.
    receive.current = (event) => {
      if (disposed || frozen.current || (event.type === 'row' && !query)) return;
      collect(pending, event);
      if (replay) collect(replay, event);
      timer ??= setTimeout(() => {
        const batch = pending;
        pending = changes();
        timer = undefined;
        if (frozen.current) return;
        const now = Date.now();
        setData((old) => old && applyChanges(old, batch, range, query, now));
      }, 50);
    };

    async function load(background = false) {
      if (replay || (background && frozen.current)) return;
      replay = changes();
      try {
        const next = await snapshot(range, page, query);
        if (!disposed && !(background && frozen.current)) {
          setData(applyChanges(next, replay, range, query, Date.now()));
          setError('');
        }
      } catch (e) {
        if (!disposed) setError(String(e));
      } finally {
        replay = undefined;
      }
    }
    void load();
    const interval = setInterval(() => void load(true), 10000);
    return () => {
      disposed = true;
      clearInterval(interval);
      clearTimeout(timer);
    };
  }, [range, page, filter, revision]);

  // Keep the telemetry clock running across navigation and range changes.
  useEffect(() => {
    let disposed = false;
    setStreamError('');
    function publish(event: LiveEvent) {
      if (disposed) return;
      if (!validEvent(event)) {
        setStreamError('Received invalid live telemetry.');
        return;
      }
      receive.current(event);
    }
    const subscriptions = [
      api.onThroughputTick((value) => publish({ type: 'tick', value })),
      api.onConnectionUpsert((value) => publish({ type: 'row', value })),
      api.onAnomalyAlert((value) => publish({ type: 'alert', value })),
      api.onAskToConnect((p) => {
        if (disposed) return;
        if (
          !p?.promptId ||
          typeof p.process?.exePath !== 'string' ||
          typeof p.process.name !== 'string'
        ) {
          setStreamError('Received an invalid connection prompt.');
          return;
        }
        setQueue((old) => (old.some((item) => item.promptId === p.promptId) ? old : [...old, p]));
        setAsking(true);
      }),
    ];
    subscriptions.forEach((sub) =>
      sub.catch((e) => {
        if (!disposed) setStreamError('Live updates unavailable. ' + String(e));
      }),
    );
    return () => {
      disposed = true;
      subscriptions.forEach(
        (sub) =>
          void sub.then(
            (stop) => stop(),
            () => {},
          ),
      );
    };
  }, [subscription]);
  useEffect(() => {
    const timer = setTimeout(() => setToast(''), 3500);
    return () => clearTimeout(timer);
  }, [toast]);
  async function perform(task: () => Promise<unknown>, message: string, criticalBinary?: string) {
    if (busy.current) {
      setToast('Another action is in progress. Please try again when it finishes.');
      return false;
    }
    busy.current = true;
    try {
      if (criticalBinary) {
        const confirmed = await new Promise<boolean>((decide) => {
          setConfirmation({ binary: criticalBinary, decide });
        });
        setConfirmation(undefined);
        if (!confirmed) return false;
      }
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
  async function update(patch: Partial<AegisSettings>) {
    if (!data) {
      setToast('Settings are still loading. Please try again.');
      return false;
    }
    return perform(() => api.updateSettings({ ...data.settings, ...patch }), 'Settings saved');
  }
  async function quickRule(exePath: string | null, allow = false, remoteIp: string | null = null) {
    if (
      (!exePath && !remoteIp) ||
      (exePath !== null && (typeof exePath !== 'string' || !exePath.trim() || hasControls(exePath))) ||
      (remoteIp !== null &&
        (typeof remoteIp !== 'string' || remoteIp.includes('/') || !validAddress(remoteIp)))
    ) {
      setToast('Missing or invalid firewall target. No rule was created.');
      return false;
    }
    const action = allow ? 'allow' : 'block';
    const name = (allow ? 'Allow ' : 'Block ') + (remoteIp ?? exePath?.split('\\').at(-1));
    return perform(
      () => api.createFirewallRule({ name, action, target: target({ exePath, remoteIp }) }),
      name + ' · Rule created',
      allow ? undefined : criticalProcess(exePath),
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
    error: error || streamError,
    refresh,
    toast,
    queue,
    setQueue,
    asking,
    setAsking,
    custom,
    setCustom,
    confirmation,
    perform,
    update,
    quickRule,
    copy,
  };
}
export type Dashboard = ReturnType<typeof useDashboard> & { data: Data };
