import { useEffect, useRef, useState } from 'react';
import { aegisApi as api } from './api/client';
import { criticalProcess, validAddress } from './api/rules';
import { hasControls } from './utils/validation';
import { applyChanges, changes, collect, validEvent, type LiveEvent } from './telemetry';
import type {
  AegisSettings,
  AegisSettingsPatch,
  AskToConnectPrompt,
  ConnectionQuery,
  IpcError,
  IpcErrorCode,
  TimeRange,
} from './types/ipc';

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
export const alertBatch = 200;
const latestAlerts = { unread: false, limit: alertBatch };
const notices: Partial<Record<IpcErrorCode, string>> = {
  PROMPT_NOT_FOUND: 'This request has already been settled.',
  SETTINGS_CONFLICT: 'The settings were changed elsewhere, so nothing was saved. Please try again.',
};
const withNew = (queue: AskToConnectPrompt[], prompts: AskToConnectPrompt[]) => [
  ...queue,
  ...prompts.filter((p) => !queue.some((known) => known.promptId === p.promptId)),
];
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
/** Reads page by page until there are `count` entries or no more. */
// shortcut: every refresh reads all these pages again, keep the older ones if logs of tens of thousands of rows get slow
async function readPages<T extends { id: string }>(
  count: number,
  size: number,
  read: (limit: number, offset: number) => Promise<T[]>,
) {
  // By id, because new entries push others to the next page, which then brings them again.
  const found = new Map<string, T>();
  for (let offset = 0, before = -1; found.size > before && found.size < count; offset += size) {
    before = found.size;
    const page = await read(size, offset);
    for (const entry of page) found.set(entry.id, entry);
    if (page.length < size) break;
  }
  return [...found.values()].slice(0, count);
}
async function snapshot(
  range: TimeRange,
  page: Page,
  query: ReturnType<typeof connectionQuery>,
  alertFilter: typeof latestAlerts,
) {
  const [overview, settings, apps, rows, nodes, rules, alerts] = await Promise.all([
    api.getOverview(range),
    api.getSettings(),
    page === 'Applications' ? api.getAppSummaries(range) : [],
    query && page === 'Connections'
      ? readPages(query.limit, connectionBatch, (limit, offset) =>
          api.getConnections({ ...query, limit, offset }),
        )
      : query
        ? api.getConnections(query)
        : [],
    ['Connections', 'World Map'].includes(page) ? api.getGeoNodes(range) : [],
    page === 'Firewall' ? api.listFirewallRules() : [],
    readPages(alertFilter.limit, alertBatch, (limit, offset) =>
      api.listAnomalies(limit, offset, alertFilter.unread),
    ),
  ]);
  return { overview, settings, apps, rows, nodes, rules, alerts };
}
type Data = Awaited<ReturnType<typeof snapshot>>;
export function useDashboard() {
  const [page, setPage] = useState<Page>('Overview');
  const [range, setRange] = useState<TimeRange>('15m');
  const [search, setSearch] = useState('');
  const [filter, setFilter] = useState<ConnectionQuery>({});
  const [alertFilter, setAlertFilter] = useState(latestAlerts);
  const [paused, showPaused] = useState(false);
  const frozen = useRef(false);
  const [loaded, setData] = useState<Data>();
  // The latest settings that a change reported. A snapshot can be older.
  const [changed, setChanged] = useState<AegisSettings>();
  const adopt = (next: AegisSettings) =>
    setChanged((old) => (old && old.settingsVersion > next.settingsVersion ? old : next));
  const data =
    loaded && changed && changed.settingsVersion > loaded.settings.settingsVersion
      ? { ...loaded, settings: changed }
      : loaded;
  const [error, setError] = useState('');
  const [streamError, setStreamError] = useState('');
  const [subscription, resubscribe] = useState(0);
  const [toast, setToast] = useState('');
  const [queue, setQueue] = useState<AskToConnectPrompt[]>([]);
  const [asking, setAsking] = useState(true);
  const listening = useRef<Promise<unknown>>(undefined);
  const announced = useRef<AskToConnectPrompt[]>([]);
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
    setAlertFilter(latestAlerts);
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

    /** Even a frozen view must not claim a protection that is gone. */
    async function checkProtection() {
      const { enforcementStatus, enforcementError, skippedRules } = await api.getOverview('15m');
      const status = { enforcementStatus, enforcementError, skippedRules };
      if (!disposed) setData((old) => old && { ...old, overview: { ...old.overview, ...status } });
    }

    async function load(background = false) {
      if (replay) return;
      if (background && frozen.current)
        return checkProtection().catch((e) => {
          if (!disposed) setError(String(e));
        });
      replay = changes();
      try {
        const next = await snapshot(range, page, query, alertFilter);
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
  }, [range, page, filter, alertFilter, revision]);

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
      (listening.current = api.onAskToConnect((p) => {
        if (disposed) return;
        if (
          !p?.promptId ||
          typeof p.process?.exePath !== 'string' ||
          typeof p.process.name !== 'string'
        ) {
          setStreamError('Received an invalid connection prompt.');
          return;
        }
        announced.current.push(p);
        setQueue((old) => withNew(old, [p]));
        setAsking(true);
      })),
      api.onSettingsChanged((next) => {
        if (disposed) return;
        if (!Number.isInteger(next?.settingsVersion)) {
          setStreamError('Received invalid settings.');
          return;
        }
        adopt(next);
        // What Windows enforces has changed as well, which only a new snapshot tells.
        setRevision((n) => n + 1);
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

  // Rules, settings and answers settle prompts without an event, so the backend's list counts. It
  // is read after subscribing, and what has been announced since then is added.
  useEffect(() => {
    let disposed = false;
    const late = (announced.current = [] as AskToConnectPrompt[]);
    listening.current
      ?.catch(() => {})
      .then(() => api.listPendingPrompts())
      .then(
        (pending) => {
          if (!disposed) setQueue(withNew(pending, late));
        },
        (e) => {
          if (!disposed) setStreamError('Pending requests unavailable. ' + String(e));
        },
      );
    return () => {
      disposed = true;
    };
  }, [revision, subscription]);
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
      const { code } = (e ?? {}) as Partial<IpcError>;
      setToast((code && notices[code]) ?? String(e));
      // The view may be outdated.
      refresh();
      return false;
    } finally {
      busy.current = false;
    }
  }
  async function update(patch: AegisSettingsPatch) {
    if (!data) {
      setToast('Settings are still loading. Please try again.');
      return false;
    }
    const { settingsVersion } = data.settings;
    return perform(async () => adopt(await api.patchSettings(patch, settingsVersion)), 'Settings saved');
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
    const name = (allow ? 'Allow ' : 'Block ') + (remoteIp ?? exePath?.split('\\').at(-1));
    return perform(
      () => api.applyQuickRule({ action: allow ? 'allow' : 'block', exePath, remoteIp }),
      name + ' · Rule saved',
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
    alertFilter,
    setAlertFilter,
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
