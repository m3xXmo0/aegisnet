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
  const [address, prefix, ...rest] = value.split('/');
  if (rest.length || !(ipaddr.IPv4.isValidFourPartDecimal(address) || ipaddr.IPv6.isValid(address)))
    return false;
  return prefix === undefined || (/^\d+$/.test(prefix) && ipaddr.isValidCIDR(value));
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
