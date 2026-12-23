import ipaddr from 'ipaddr.js';
import type { ConnectionRecord, FirewallRuleTarget } from '../types/ipc';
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
export function applies(t: FirewallRuleTarget, row: ConnectionRecord) {
  if (
    (t.exePath && t.exePath.toLowerCase() !== row.process.exePath.toLowerCase()) ||
    (t.protocol && t.protocol !== row.protocol) ||
    (t.direction && t.direction !== row.direction) ||
    (t.remotePort && t.remotePort !== row.remotePort) ||
    (t.domain && t.domain.toLowerCase() !== row.domain?.toLowerCase())
  )
    return false;
  if (t.remoteIp || t.remoteCidr) {
    const addr = ipaddr.parse(row.remoteIp);
    if (t.remoteIp && ipaddr.parse(t.remoteIp).toString() !== addr.toString()) return false;
    if (t.remoteCidr) {
      const [subnet, bits] = ipaddr.parseCIDR(t.remoteCidr);
      return addr.kind() === subnet.kind() && addr.match(subnet, bits);
    }
  }
  return true;
}
