const numbers = new Intl.NumberFormat('en-US', { maximumFractionDigits: 2 });
export function formatBytes(value: number) {
  if (!Number.isFinite(value) || value <= 0) return '0 B';
  const units = ['B', 'KB', 'MB', 'GB', 'TB', 'PB', 'EB'];
  const unit = Math.min(units.length - 1, Math.max(0, Math.floor(Math.log10(value) / 3)));
  return numbers.format(value / 1000 ** unit) + ' ' + units[unit];
}
export const formatSpeed = (bytesPerSecond: number) => formatBytes(bytesPerSecond) + '/s';
const clock = new Intl.DateTimeFormat('en-GB', { timeStyle: 'medium' });
const dateTime = new Intl.DateTimeFormat('en-GB', { dateStyle: 'medium', timeStyle: 'medium' });
export const time = (ms: number) => clock.format(ms);
export const absolute = (ms: number) => dateTime.format(ms);
export function relative(ms: number, now = Date.now()) {
  const seconds = Math.max(0, Math.floor((now - ms) / 1000));
  if (!seconds) return 'now';
  if (seconds < 60) return seconds + 's ago';
  if (seconds < 3600) return Math.floor(seconds / 60) + 'm ago';
  if (seconds < 86400) return Math.floor(seconds / 3600) + 'h ago';
  return Math.floor(seconds / 86400) + 'd ago';
}
const regions = new Intl.DisplayNames('en', { type: 'region', fallback: 'none' });
export const country = (code: string) =>
  /^[a-z]{2}$/i.test(code) ? (regions.of(code.toUpperCase()) ?? code) : 'Unknown';
export const flag = (code: string) =>
  /^[a-z]{2}$/i.test(code)
    ? Array.from(code.toUpperCase(), (c) => String.fromCodePoint(c.charCodeAt(0) + 127397)).join('')
    : '—';
export const endpoint = (ip: string, port: number) =>
  (ip.includes(':') ? '[' + ip + ']' : ip) + ':' + port;
export const network = (ip: string, prefix?: number) => (prefix == null ? ip : ip + '/' + prefix);
export const total = (row: { bytesSent: number; bytesReceived: number }) =>
  row.bytesSent + row.bytesReceived;
export function matches(search: string, ...values: unknown[]) {
  return values.join(' ').toLowerCase().includes(search.trim().toLowerCase());
}
