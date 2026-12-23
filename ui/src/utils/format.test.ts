import { describe, it, expect } from 'vitest';
import {
  formatBytes,
  formatSpeed,
  flag,
  country,
  endpoint,
  network,
  relative,
  time,
  absolute,
} from './format';
describe('telemetry formats', () => {
  it.each([
    [0, '0 B'],
    [-1, '0 B'],
    [NaN, '0 B'],
    [Infinity, '0 B'],
    [999, '999 B'],
    [1000, '1 KB'],
    [1500000, '1.5 MB'],
    [1e12, '1 TB'],
    [1e18, '1 EB'],
  ] as const)('formats %s', (n, label) => {
    expect(formatBytes(n)).toBe(label);
    expect(formatSpeed(n)).toBe(label + '/s');
  });
  it('formats addresses and masks', () => {
    expect(endpoint('2001:db8::1', 443)).toBe('[2001:db8::1]:443');
    expect(endpoint('1.1.1.1', 53)).toBe('1.1.1.1:53');
    expect(network('0.0.0.0', 0)).toBe('0.0.0.0/0');
    expect(network('::1')).toBe('::1');
  });
  it('handles local time, boundaries and clock skew', () => {
    expect(time(0)).toMatch(/^\d\d:\d\d:\d\d$/);
    expect(absolute(0)).toContain(time(0));
    expect(relative(20, 0)).toBe('now');
    expect(relative(0, 60000)).toBe('1m ago');
    expect(relative(0, 86400000)).toBe('1d ago');
  });
  it('maps ISO regions and handles missing codes', () => {
    expect(flag('de')).toBe('🇩🇪');
    expect(country('jp')).toBe('Japan');
    expect(country('')).toBe('Unknown');
    expect(flag('..')).toBe('—');
  });
});
