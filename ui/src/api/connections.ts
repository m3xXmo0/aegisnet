import type { ConnectionQuery, ConnectionRecord } from '../types/ipc';
import { matches } from '../utils/format';

const day = 86400000;
export const durations = {
  '15m': 900000,
  '1h': 3600000,
  '24h': day,
  '7d': 7 * day,
  '30d': 30 * day,
  all: Infinity,
};

export function matchesConnection(r: ConnectionRecord, q: ConnectionQuery, cutoff: number) {
  return (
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
      ))
  );
}

export function newestFirst(a: ConnectionRecord, b: ConnectionRecord) {
  return b.lastSeenMs - a.lastSeenMs || b.firstSeenMs - a.firstSeenMs;
}
