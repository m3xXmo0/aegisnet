import ipaddr from 'ipaddr.js';
import type { ConnectionRecord, Direction, FirewallRule, FirewallRuleTarget } from '../types/ipc';
/** A connection, or a prompt about one, which is always outbound. */
export type Flow = Pick<
  ConnectionRecord,
  'process' | 'protocol' | 'remoteIp' | 'remotePort' | 'domain'
> & { direction?: Direction };
export function target(fields: Partial<FirewallRuleTarget>): FirewallRuleTarget {
  return {
    exePath: null,
    remoteIp: null,
    remoteCidr: null,
    domain: null,
    remotePort: null,
    protocol: null,
    direction: 'outbound',
    ...fields,
  };
}
export function validAddress(value: string) {
  if (value.length > 49 || /[^a-f0-9:./]/i.test(value)) return false;
  const [address, prefix, ...rest] = value.split('/');
  if (rest.length) return false;
  const ipv6 = address.includes(':');
  if (ipv6) {
    // ipaddr also accepts scope IDs and non-decimal embedded IPv4 forms.
    const tail = address.slice(address.lastIndexOf(':') + 1);
    if (
      /[a-f0-9]{5}/i.test(address) ||
      (address.includes('.') && !ipaddr.IPv4.isValidFourPartDecimal(tail)) ||
      !ipaddr.IPv6.isValid(address)
    )
      return false;
  } else if (!ipaddr.IPv4.isValidFourPartDecimal(address)) return false;
  return (
    prefix === undefined || (/^(?:0|[1-9]\d{0,2})$/.test(prefix) && Number(prefix) <= (ipv6 ? 128 : 32))
  );
}
export function validDomain(value: string) {
  const labels = value.split('.');
  return (
    value.length <= 253 &&
    labels.length > 1 &&
    !ipaddr.IPv4.isValid(value) &&
    /[a-z]/i.test(labels.at(-1) ?? '') &&
    labels.every((s) => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(s))
  );
}

const critical = new Set(['system', 'svchost.exe', 'lsass.exe', 'services.exe', 'wininit.exe']);
export function criticalProcess(...identifiers: (string | null | undefined)[]) {
  for (const id of identifiers) {
    if (typeof id !== 'string') continue;
    const name = id
      .trim()
      .split(/[\\/]/)
      .at(-1)
      ?.replace(/[ .]+$/, '')
      .toLowerCase();
    if (name && critical.has(name)) return name;
  }
}
export const expired = ({ expiresAtMs }: FirewallRule) =>
  expiresAtMs !== null && expiresAtMs <= Date.now();

type Addresses = Pick<FirewallRuleTarget, 'remoteIp' | 'remoteCidr'>;
function network({ remoteIp, remoteCidr }: Addresses) {
  if (!remoteIp) return remoteCidr ? ipaddr.parseCIDR(remoteCidr) : undefined;
  const ip = ipaddr.process(remoteIp);
  return [ip, ip.toByteArray().length * 8] as const;
}
/** Compares any notation, so that `1.1.1.1` equals `1.1.1.1/32`. */
export const sameNetwork = (a: Addresses, b: Addresses) => String(network(a)) === String(network(b));
export function covers(addresses: Addresses, ip: string) {
  const net = network(addresses);
  if (!net) return true;
  const addr = ipaddr.process(ip);
  return addr.kind() === net[0].kind() && addr.match(net[0], net[1]);
}
export function applies(t: FirewallRuleTarget, row: Flow) {
  if (
    (t.exePath && t.exePath.toLowerCase() !== row.process.exePath.toLowerCase()) ||
    (t.protocol && t.protocol !== row.protocol) ||
    (t.direction && t.direction !== (row.direction ?? 'outbound')) ||
    (t.remotePort && t.remotePort !== row.remotePort) ||
    (t.domain && t.domain.toLowerCase() !== row.domain?.toLowerCase())
  )
    return false;
  return covers(t, row.remoteIp);
}
