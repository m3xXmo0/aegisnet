import { useRef, useState } from 'react';
import { House, Minus, Plus, RotateCcw, X, ArrowRight, Globe2 } from 'lucide-react';
import { feature } from 'topojson-client';
import atlas from 'world-atlas/countries-110m.json';
import type { Dashboard } from './dashboard';
import { project, filterNodes, regionKey, rankCountries } from './utils/geo';
import { flag, formatBytes, total } from './utils/format';
import './styles/map.css';

// Natural Earth 1:110m via world-atlas, projected once with no tile requests.
const topology = atlas as unknown as Parameters<typeof feature>[0];
const countries = topology.objects.countries;
if (countries.type !== 'GeometryCollection') throw Error('Missing bundled map geometry');
const world = feature(topology, countries);
const outlines = world.features.map(({ geometry }) => {
  const rings =
    geometry.type === 'Polygon'
      ? geometry.coordinates
      : geometry.type === 'MultiPolygon'
        ? geometry.coordinates.flat()
        : [];
  return rings
    .map(
      (ring) =>
        'M' +
        ring
          .map(([lon, lat]) =>
            project(lon, lat)
              .map((x) => x.toFixed(2))
              .join(','),
          )
          .join('L') +
        'Z',
    )
    .join('');
});
const initial = { x: 500, y: 250, zoom: 1 };
const homes: Record<string, number[]> = {
  'Berlin, Germany': [13.405, 52.52],
  'London, UK': [-0.13, 51.51],
  'New York, US': [-74, 40.71],
  'San Francisco, US': [-122.42, 37.77],
  'São Paulo, Brazil': [-46.63, -23.55],
  'Tokyo, Japan': [139.69, 35.68],
  Singapore: [103.82, 1.35],
  'Sydney, Australia': [151.21, -33.87],
  'Cape Town, South Africa': [18.42, -33.92],
};
export function WorldMapPage({ d }: { d: Dashboard }) {
  const [home, setHome] = useState(() => localStorage.getItem('map-home') ?? Object.keys(homes)[0]);
  const [lon, lat] = homes[home] ?? homes['Berlin, Germany'];
  const [hx, hy] = project(lon, lat);
  const [view, setView] = useState(initial);
  const drag = useRef<{ x: number; y: number; cx: number; cy: number } | undefined>(undefined);
  const [selected, select] = useState('');
  const [hover, setHover] = useState<{ key: string; x: number; y: number }>();
  const nodes = filterNodes(d.data.nodes, d.search);
  const countries = rankCountries(nodes);
  const max = countries[0]?.bytes || 1;
  const region = nodes.filter((n) => regionKey(n) === selected || n.countryCode === selected);
  const tip = nodes.find((n) => regionKey(n) === hover?.key);
  const rows = d.data.rows.filter(
    (r) => r.geo && region.some((n) => regionKey(n) === regionKey(r.geo!)),
  );
  const active = new Set(d.data.rows.filter((r) => r.isActive && r.geo).map((r) => regionKey(r.geo!)));
  const { x, y, zoom } = view;
  function move(cx: number, cy: number, z: number) {
    const w = 500 / z,
      h = 250 / z;
    setView({ x: Math.min(1000 - w, Math.max(w, cx)), y: Math.min(500 - h, Math.max(h, cy)), zoom: z });
  }
  const cities = region
    .map((n) => n.city)
    .filter(Boolean)
    .join(', ');
  return (
    <div className="mapLayout">
      <section className="panel mapPanel">
        <div className="panelTitle">
          <h2>
            <Globe2 />
            {countries.length} countries
          </h2>
          <label className="inline">
            <House />
            <select
              aria-label="Home location"
              value={home}
              onChange={(e) => {
                setHome(e.target.value);
                localStorage.setItem('map-home', e.target.value);
              }}
            >
              {Object.keys(homes).map((key) => (
                <option key={key}>{key}</option>
              ))}
            </select>
          </label>
        </div>
        <div className="map">
          <svg
            className="world"
            viewBox={[x - 500 / zoom, y - 250 / zoom, 1000 / zoom, 500 / zoom].join(' ')}
            onPointerDown={(e) => {
              if (e.target instanceof SVGCircleElement) return;
              e.currentTarget.setPointerCapture(e.pointerId);
              drag.current = { x: e.clientX, y: e.clientY, cx: x, cy: y };
            }}
            onLostPointerCapture={() => (drag.current = undefined)}
            onPointerMove={(e) => {
              const start = drag.current;
              if (start) {
                const scale = 1000 / e.currentTarget.clientWidth / zoom;
                move(
                  start.cx + (start.x - e.clientX) * scale,
                  start.cy + (start.y - e.clientY) * scale,
                  zoom,
                );
              }
            }}
          >
            <defs>
              <pattern id="grid" patternUnits="userSpaceOnUse" width="41.667" height="41.667">
                <path d="M0 42V0H42" stroke="#1b293b" strokeWidth="1" fill="none" />
              </pattern>
            </defs>
            <rect width="1000" height="500" fill="url(#grid)" />
            <g fill="#213044" stroke="#42546a" strokeWidth=".65" fillRule="evenodd">
              {outlines.map((path, i) => (
                <path key={i} d={path} />
              ))}
            </g>
            {nodes.map((n) => {
              const [dx, dy] = project(n.longitude, n.latitude);
              const key = regionKey(n);
              const r = (3 + 6 * Math.sqrt(total(n) / max)) / Math.sqrt(zoom);
              const arc =
                'M' +
                hx +
                ',' +
                hy +
                ' Q' +
                (hx + dx) / 2 +
                ',' +
                Math.max(3, Math.min(hy, dy) - Math.hypot(dx - hx, dy - hy) * 0.34) +
                ' ' +
                dx +
                ',' +
                dy;
              return (
                <g key={key}>
                  {active.has(key) && (
                    <g stroke="var(--cyan)" strokeWidth={1.3 / zoom} fill="none">
                      <path d={arc} opacity=".35" />
                      <path d={arc} className="flow" />
                    </g>
                  )}
                  <g
                    transform={'translate(' + dx + ',' + dy + ')'}
                    role="button"
                    aria-label={(n.city ?? n.countryName) + ' · ' + n.connectionCount + ' connections'}
                    tabIndex={0}
                    className="node"
                    onClick={() => {
                      select(key);
                      setHover(undefined);
                    }}
                    onKeyDown={(e) => {
                      if (e.key === 'Enter' || e.key === ' ') {
                        e.preventDefault();
                        select(key);
                      }
                    }}
                    onPointerEnter={(e) => {
                      const rect = e.currentTarget.ownerSVGElement!.getBoundingClientRect();
                      setHover({ key, x: e.clientX - rect.left, y: e.clientY - rect.top });
                    }}
                    onPointerLeave={() => setHover(undefined)}
                  >
                    <circle
                      r={r + 4 / zoom}
                      fill="none"
                      stroke={n.blockedCount ? '#ff885c' : 'var(--cyan)'}
                      opacity=".65"
                      strokeWidth={1.7 / zoom}
                      className={n.blockedCount ? '' : 'pulse'}
                    />
                    <circle
                      r={r}
                      fill={n.blockedCount === n.connectionCount ? '#ff755c' : '#22d3ee'}
                      stroke={region.includes(n) ? 'white' : '#08232c'}
                      strokeWidth={1.6 / zoom}
                    />
                  </g>
                </g>
              );
            })}
            <g pointerEvents="none">
              <circle cx={hx} cy={hy} r={5 / zoom} stroke="#fff" strokeWidth={2 / zoom} fill="#b064fa" />
              <text x={hx} y={hy - 11 / zoom} textAnchor="middle" fill="white" fontSize={12 / zoom}>
                Home
              </text>
            </g>
          </svg>
          {tip && hover && (
            <div
              className="tooltip"
              style={{
                left: 'clamp(0px,' + (hover.x + 10) + 'px,100% - 220px)',
                top: 'clamp(0px,' + (hover.y + 8) + 'px,100% - 160px)',
              }}
            >
              <strong>
                {tip.city} · {tip.countryName}
              </strong>
              <div className="down">
                {formatBytes(total(tip))} · {tip.connectionCount} connections
              </div>
              <div>{tip.topApps.slice(0, 3).join(', ')}</div>
              <div className="muted">{tip.topDomains.slice(0, 2).join(', ')}</div>
            </div>
          )}
        </div>
        <div className="mapFoot">
          <div className="legend">
            <span>
              <i className="down" />
              Traffic
            </span>
            <span>
              <i className="danger" />
              Blocked
            </span>
            <span>
              <i className="up" />
              Home
            </span>
          </div>
          <div className="inline">
            <button
              className="button icon"
              title="Zoom out"
              disabled={zoom === 1}
              onClick={() => move(x, y, zoom / 2)}
            >
              <Minus />
            </button>
            {zoom}×
            <button
              className="button icon"
              title="Zoom in"
              disabled={zoom >= 8}
              onClick={() => move(x, y, zoom * 2)}
            >
              <Plus />
            </button>
            <button
              className="icon"
              title="Reset view"
              onClick={() => {
                setView(initial);
                select('');
              }}
            >
              <RotateCcw />
            </button>
          </div>
        </div>
      </section>
      <section className="panel rankings">
        {region.length ? (
          <>
            <div className="panelTitle">
              <h2>
                {flag(region[0].countryCode)} {region[0].countryName}
              </h2>
              <button className="icon" title="Close inspector" onClick={() => select('')}>
                <X />
              </button>
            </div>
            <p className="muted">{cities}</p>
            <div className="detailRow">
              {formatBytes(region.reduce((sum, n) => sum + total(n), 0))}
              <span className="danger">
                {region.reduce((sum, n) => sum + n.blockedCount, 0)} blocked
              </span>
            </div>
            <button
              className="link down"
              onClick={() =>
                d.navigate('Connections', selected.length === 2 ? '' : (region[0].city ?? ''), {
                  countryCode: region[0].countryCode,
                })
              }
            >
              Jump to filtered connections
              <ArrowRight />
            </button>
            <h3>Applications</h3>
            {[...new Set([...region.flatMap((n) => n.topApps), ...rows.map((r) => r.process.name)])].map(
              (name) => (
                <div key={name}>{name}</div>
              ),
            )}
            <h3>Domains</h3>
            {[
              ...new Set([
                ...region.flatMap((n) => n.topDomains),
                ...rows.map((r) => r.domain ?? r.remoteIp),
              ]),
            ].map((name) => (
              <div key={name}>{name}</div>
            ))}
          </>
        ) : (
          <>
            <h2>Country ranking</h2>
            {countries.map((c) => (
              <button key={c.code} title={c.count + ' connections'} onClick={() => select(c.code)}>
                <span>
                  {flag(c.code)} {c.name}
                </span>
                <span>{formatBytes(c.bytes)}</span>
                <i style={{ width: (100 * c.bytes) / max + '%' }} />
              </button>
            ))}
            {!countries.length && <p>No mapped traffic in this selection.</p>}
          </>
        )}
      </section>
    </div>
  );
}
