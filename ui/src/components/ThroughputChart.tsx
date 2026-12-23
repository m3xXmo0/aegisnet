import { useEffect, useRef, useState } from 'react';
import type { ThroughputSample } from '../types/ipc';
import { absolute, formatSpeed, time } from '../utils/format';
const traces = [
  ['downloadBps', '#22d3ee'],
  ['uploadBps', '#b063ff'],
] as const;
const left = 76,
  right = 18,
  top = 14,
  bottom = 29;
const peak = (series: ThroughputSample[]) =>
  series.reduce((max, s) => Math.max(max, s.downloadBps, s.uploadBps), 1);
const dayLabel = new Intl.DateTimeFormat('en-GB', { month: 'short', day: 'numeric' });

type Grid = { key: string; ctx: CanvasRenderingContext2D; labels: string[] };

function gridLayer(
  cached: Grid | undefined,
  width: number,
  height: number,
  ratio: number,
  step: number,
  start: number,
  span: number,
) {
  // Ignore sub-second clock jitter in the live window.
  const key = [width, height, ratio, step, Math.round(span / 1000)].join('/');
  if (cached?.key !== key) {
    const canvas = document.createElement('canvas');
    canvas.width = (width + left + right) * ratio;
    canvas.height = (height + top + bottom) * ratio;
    const g = canvas.getContext('2d');
    if (!g) return;
    g.scale(ratio, ratio);
    g.font = '11px "Geist Variable",sans-serif';
    g.fillStyle = '#929bad';
    g.strokeStyle = '#242835';
    g.setLineDash([3, 4]);
    for (let i = 0; i <= 4; i++) {
      const y = top + height * (1 - i / 4);
      g.fillText(formatSpeed(i * step), 3, y + 4);
      g.beginPath();
      g.moveTo(left, y);
      g.lineTo(left + width, y);
      g.stroke();
    }
    cached = { key, ctx: g, labels: [] };
  }
  // A sliding window can cross a minute or day boundary without changing scale.
  const g = cached.ctx;
  const count = Math.max(2, Math.min(10, Math.floor(width / 88)));
  const labels = Array.from({ length: count + 1 }, (_, i) => {
    const ms = start + (span * i) / count;
    return span > 86400000 ? dayLabel.format(ms) : time(ms).slice(0, 5);
  });
  if (labels.some((label, i) => label !== cached.labels[i])) {
    g.clearRect(0, top + height + 10, left + width + right, bottom - 10);
    labels.forEach((label, i) => {
      g.textAlign = i === count ? 'right' : i === 0 ? 'left' : 'center';
      g.fillText(label, left + (width * i) / count, top + height + bottom - 3);
    });
    cached.labels = labels;
  }
  return cached;
}

export function ThroughputChart({ series }: { series: ThroughputSample[] }) {
  const ref = useRef<HTMLCanvasElement>(null);
  const grid = useRef<Grid>(undefined);
  const [cursor, hover] = useState<number>();
  const [size, resize] = useState({ width: 0, height: 0 });
  const previous = useRef<ThroughputSample[]>([]);
  const width = size.width - left - right,
    height = size.height - top - bottom;
  const count = Math.max(1, Math.min(series.length - 1, Math.floor(width / 5)));
  const bucket =
    cursor === undefined || width <= 0
      ? 0
      : Math.round(Math.max(0, Math.min(1, (cursor - left) / width)) * count);
  const plotted = (i: number) => Math.round((i * (series.length - 1)) / count);
  const point = series[plotted(bucket)];
  // The line skips samples if there are too many, but none of their blocks may get lost.
  const blocked = series
    .slice(bucket && plotted(bucket - 1) + 1, plotted(bucket) + 1)
    .reduce((sum, s) => sum + s.blockedCount, 0);
  const crossX = left + (width * bucket) / count;
  useEffect(() => {
    if (!ref.current) return;
    const observer = new ResizeObserver(([entry]) =>
      resize({ width: entry.contentRect.width, height: entry.contentRect.height }),
    );
    observer.observe(ref.current);
    return () => observer.disconnect();
  }, []);
  useEffect(() => {
    const canvas = ref.current;
    if (!canvas) return;
    const ctx = canvas.getContext('2d');
    if (!ctx || width <= 0 || height <= 0) return;
    const ratio = window.devicePixelRatio;
    const pixelWidth = Math.floor(size.width * ratio);
    const pixelHeight = Math.floor(size.height * ratio);
    if (canvas.width !== pixelWidth) canvas.width = pixelWidth;
    if (canvas.height !== pixelHeight) canvas.height = pixelHeight;
    ctx.setTransform(ratio, 0, 0, ratio, 0, 0);
    if (!series.length) {
      previous.current = [];
      ctx.clearRect(0, 0, size.width, size.height);
      return;
    }
    const maximum = peak(series);
    const unit = 10 ** Math.floor(Math.log10(maximum / 4));
    const step = Math.ceil(maximum / 4 / unit) * unit;
    const first = series[0],
      last = series[series.length - 1];
    const old = previous.current;
    previous.current = series;
    const animate =
      old.length === series.length &&
      last.timestampMs - old[old.length - 1].timestampMs <= 2000 &&
      !matchMedia('(prefers-reduced-motion: reduce)').matches;
    grid.current = gridLayer(
      grid.current,
      width,
      height,
      ratio,
      step,
      first.timestampMs,
      last.timestampMs - first.timestampMs,
    );
    if (!grid.current) return;
    const layer = grid.current.ctx.canvas;
    const start = performance.now();
    let frame = 0;
    const render = (now: number) => {
      const progress = animate ? Math.min(1, Math.max(0, (now - start) / 300)) : 1;
      const mix = 1 - (1 - progress) ** 3;
      const c = ctx;
      c.clearRect(0, 0, size.width, size.height);
      c.drawImage(layer, 0, 0, size.width, size.height);
      for (const [key, color] of traces) {
        const path = new Path2D();
        let lastY = 0;
        for (let i = 0; i <= count; i++) {
          const j = plotted(i);
          const value = series[j][key] * mix + (old[j]?.[key] ?? 0) * (1 - mix);
          const x = left + (width * i) / count,
            y = top + height * (1 - value / (4 * step));
          const mid = x - (width / count) * 0.48;
          if (!i) path.moveTo(x, y);
          else path.bezierCurveTo(mid, lastY, mid, y, x, y);
          lastY = y;
        }
        const fill = c.createLinearGradient(0, top, 0, height + top);
        fill.addColorStop(0, color + '66');
        fill.addColorStop(1, color + '08');
        c.strokeStyle = color;
        c.lineWidth = 2;
        c.stroke(path);
        path.lineTo(left + width, height + top);
        path.lineTo(left, height + top);
        path.closePath();
        c.fillStyle = fill;
        c.fill(path);
        c.beginPath();
        c.arc(left + width, lastY, 3.4, 0, Math.PI * 2);
        c.fillStyle = color;
        c.shadowColor = color;
        c.shadowBlur = 10;
        c.fill();
        c.shadowBlur = 0;
      }
      if (progress < 1) frame = requestAnimationFrame(render);
    };
    render(start);
    return () => cancelAnimationFrame(frame);
  }, [series, size, width, height, count]);
  return (
    <div className="chart">
      <canvas
        aria-label="Download and upload speed over time"
        ref={ref}
        onPointerMove={(e) => hover(e.nativeEvent.offsetX)}
        onPointerLeave={() => hover(undefined)}
      />
      {!series.length && <div className="empty">Waiting for throughput samples…</div>}
      {point && cursor !== undefined && (
        <>
          <i className="cross" style={{ left: crossX }} />
          <div
            className="tooltip"
            style={{
              left: Math.max(
                0,
                Math.min(size.width - 200, crossX > size.width / 2 ? crossX - 211 : crossX + 10),
              ),
            }}
          >
            <strong>{absolute(point.timestampMs)}</strong>
            <div className="down">Download {formatSpeed(point.downloadBps)}</div>
            <div className="up">Upload {formatSpeed(point.uploadBps)}</div>
            <div>{point.activeConnections} active</div>
            <div>{blocked} blocked in this interval</div>
          </div>
        </>
      )}
    </div>
  );
}
