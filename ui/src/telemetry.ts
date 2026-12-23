import { durations, matchesConnection, newestFirst } from './api/connections';
import type {
  AnomalyAlert,
  ConnectionQuery,
  ConnectionRecord,
  OverviewSnapshot,
  ThroughputSample,
  TimeRange,
} from './types/ipc';

const liveSamples = 900;
export type LiveEvent =
  | { type: 'tick'; value: ThroughputSample }
  | { type: 'row'; value: ConnectionRecord }
  | { type: 'alert'; value: AnomalyAlert };

export function validEvent(event: LiveEvent) {
  const { type, value } = event;
  if (!value) return false;
  if (type === 'row') {
    return (
      !!value.id &&
      typeof value.process?.exePath === 'string' &&
      Number.isFinite(value.lastSeenMs) &&
      Number.isFinite(value.firstSeenMs)
    );
  }
  if (!Number.isFinite(value.timestampMs) || Math.abs(value.timestampMs) > 8.64e15) return false;
  if (type === 'alert') return !!value.id && typeof value.acknowledged === 'boolean';
  return [value.downloadBps, value.uploadBps, value.activeConnections, value.blockedCount].every(
    (n) => Number.isFinite(n) && n >= 0,
  );
}

export function changes() {
  return {
    ticks: new Map<number, ThroughputSample>(),
    rows: new Map<string, ConnectionRecord>(),
    alerts: new Map<string, AnomalyAlert>(),
  };
}
type Changes = ReturnType<typeof changes>;

export function collect(batch: Changes, event: LiveEvent) {
  const { type, value } = event;
  if (type === 'tick') {
    batch.ticks.set(value.timestampMs, value);
  } else if (type === 'row') {
    const previous = batch.rows.get(value.id);
    if (!previous || previous.lastSeenMs <= value.lastSeenMs) batch.rows.set(value.id, value);
  } else {
    batch.alerts.set(value.id, value);
  }
}

function tick(overview: OverviewSnapshot, sample: ThroughputSample, range: TimeRange) {
  const { series } = overview;
  const last = series.at(-1);
  if (last && sample.timestampMs < last.timestampMs) return overview;
  const repeated = last?.timestampMs === sample.timestampMs;
  // A sample counts the blocks of its own interval only.
  // shortcut: what a slow snapshot already contains counts twice until the next refresh, needs the snapshot's time to avoid
  const blocked = repeated ? 0 : sample.blockedCount;
  // Longer ranges contain rollups. Update their live endpoint without filling
  // the chart with one-second points between historical buckets.
  const rolledUp =
    range !== '15m' && series.length > 2 && series[1].timestampMs - series[0].timestampMs > 2000;
  const replace = repeated || rolledUp;
  const cutoff = sample.timestampMs - durations[range];
  const end = replace ? series.length - 1 : series.length;
  // Keep the backend's resolution if it supplied a larger historical window.
  const capacity = Math.max(liveSamples, series.length);
  let start = Math.max(0, end + 1 - capacity);
  while (start < end && series[start].timestampMs < cutoff) start++;
  const next = series.slice(start, end);
  next.push(last && rolledUp ? { ...sample, blockedCount: last.blockedCount + blocked } : sample);
  return {
    ...overview,
    series: next,
    activeConnections: sample.activeConnections,
    currentUploadBps: sample.uploadBps,
    currentDownloadBps: sample.downloadBps,
    blockedConnections: overview.blockedConnections + blocked,
  };
}

function upsertRows(
  rows: ConnectionRecord[],
  updates: Changes['rows'],
  query: ConnectionQuery,
  now: number,
) {
  const cutoff = now - durations[query.range ?? 'all'];
  const pending = new Map(updates);
  const kept = rows.filter((row) => {
    const update = pending.get(row.id);
    if (update && update.lastSeenMs >= row.lastSeenMs) return false;
    pending.delete(row.id);
    return row.lastSeenMs >= cutoff;
  });
  const incoming = [...pending.values()].filter((row) => matchesConnection(row, query, cutoff));
  if (!incoming.length && kept.length === rows.length) return rows;
  return incoming.concat(kept).sort(newestFirst).slice(0, query.limit);
}

type LiveData = { overview: OverviewSnapshot; rows: ConnectionRecord[]; alerts: AnomalyAlert[] };
export function applyChanges<T extends LiveData>(
  data: T,
  batch: Changes,
  range: TimeRange,
  query: ConnectionQuery | undefined,
  now: number,
): T {
  let { overview, rows, alerts } = data;
  for (const sample of batch.ticks.values()) overview = tick(overview, sample, range);
  if (query && batch.rows.size) rows = upsertRows(rows, batch.rows, query, now);
  if (batch.alerts.size) {
    const byId = new Map(alerts.map((a) => [a.id, a]));
    let unread = overview.unreadAnomalies;
    for (const alert of batch.alerts.values()) {
      const previous = byId.get(alert.id);
      if (previous && previous.timestampMs > alert.timestampMs) continue;
      if (previous && !previous.acknowledged) unread--;
      if (!alert.acknowledged) unread++;
      byId.set(alert.id, alert);
    }
    alerts = [...byId.values()].sort((a, b) => b.timestampMs - a.timestampMs);
    overview = { ...overview, unreadAnomalies: Math.max(0, unread) };
  }
  if (overview === data.overview && rows === data.rows && alerts === data.alerts) return data;
  return { ...data, overview, rows, alerts };
}
