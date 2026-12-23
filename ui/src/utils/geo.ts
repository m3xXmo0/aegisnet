import type { GeoMapNode, GeoInfo } from '../types/ipc';
import { matches, total } from './format';
export function project(longitude: number, latitude: number) {
  return [
    ((Math.min(180, Math.max(-180, longitude)) + 180) * 1000) / 360,
    ((90 - Math.min(90, Math.max(-90, latitude))) * 500) / 180,
  ];
}
export const regionKey = (n: GeoMapNode | GeoInfo) =>
  [n.countryCode, n.city, n.latitude, n.longitude].join('/');
export function filterNodes(nodes: GeoMapNode[], query: string) {
  return nodes.filter(
    (n) =>
      Number.isFinite(n.longitude) &&
      Number.isFinite(n.latitude) &&
      matches(query, n.countryName, n.countryCode, n.city, ...n.topApps, ...n.topDomains),
  );
}
export function rankCountries(nodes: GeoMapNode[]) {
  const entries = new Map<string, { name: string; code: string; bytes: number; count: number }>();
  for (const n of nodes) {
    const entry = entries.get(n.countryCode) ?? {
      name: n.countryName,
      code: n.countryCode,
      bytes: 0,
      count: 0,
    };
    entry.bytes += total(n);
    entry.count += n.connectionCount;
    entries.set(n.countryCode, entry);
  }
  return [...entries.values()].sort((a, b) => b.bytes - a.bytes);
}
