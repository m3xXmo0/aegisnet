import { it, expect } from 'vitest';
import { feature } from 'topojson-client';
import atlas from 'world-atlas/countries-110m.json';
import { MockEngine } from '../api/mockEngine';
import { project, projectRing, filterNodes, rankCountries, regionKey } from './geo';
it('keeps date-line vertices with their adjacent country outlines', () => {
  const island = projectRing([
    [-180, 69],
    [-179, 69],
    [179, 70],
    [180, 69],
    [-180, 69],
  ]);
  expect(island[0].every(([x]) => x < 5)).toBe(true);
  expect(island[1].every(([x]) => x > 995)).toBe(true);
});
it('projects every bundled nonpolar outline without transoceanic strokes', () => {
  const topology = atlas as unknown as Parameters<typeof feature>[0];
  const countries = topology.objects.countries;
  if (countries.type !== 'GeometryCollection') throw Error('Missing countries');
  for (const { geometry, properties } of feature(topology, countries).features) {
    if (properties?.name === 'Antarctica') continue;
    const rings =
      geometry.type === 'Polygon'
        ? geometry.coordinates
        : geometry.type === 'MultiPolygon'
          ? geometry.coordinates.flat()
          : [];
    for (const ring of rings.flatMap(projectRing)) {
      expect(
        ring.some(([x], i) => i > 0 && Math.abs(x - ring[i - 1][0]) > 500),
        properties?.name,
      ).toBe(false);
    }
  }
});
it('projects poles, clamps invalid bounds and centers the prime meridian', () => {
  expect(project(-180, 90)).toEqual([0, 0]);
  expect(project(190, -100)).toEqual([1000, 500]);
  expect(project(0, 0)).toEqual([500, 250]);
  const [x, y] = project(139.69, 35.68);
  expect(x).toBeCloseTo(888.03, 1);
  expect(y).toBeCloseTo(150.89, 1);
});
it('filters regions by city, app and hostname and ranks combined country traffic', () => {
  const nodes = new MockEngine().getGeoNodes('all');
  expect(filterNodes(nodes, 'ToKyo')[0].countryCode).toBe('JP');
  expect(filterNodes(nodes, 'api.github.com')[0].city).toBe('Ashburn');
  expect(filterNodes(nodes, 'chrome.exe').length).toBeGreaterThan(1);
  expect(filterNodes(nodes, 'unmatched')).toEqual([]);
  const us = nodes.filter((n) => n.countryCode === 'US');
  expect(new Set(us.map(regionKey)).size).toBe(2);
  expect(rankCountries(us)).toEqual([
    {
      name: 'United States',
      code: 'US',
      bytes: us.reduce((sum, n) => sum + n.bytesSent + n.bytesReceived, 0),
      count: us.reduce((sum, n) => sum + n.connectionCount, 0),
    },
  ]);
});
