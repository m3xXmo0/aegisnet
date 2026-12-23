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
export function ThroughputChart({ series }: { series: ThroughputSample[] }) {
  const ref = useRef<HTMLCanvasElement>(null);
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
  const point = series[Math.round((bucket * (series.length - 1)) / count)];
  const crossX = left + (width * bucket) / count;
  useEffect(() => {
    const observer = new ResizeObserver(([entry]) =>
      resize({ width: entry.contentRect.width, height: entry.contentRect.height }),
    );
    observer.observe(ref.current!);
    return () => observer.disconnect();
  }, []);
  useEffect(() => {
    const canvas = ref.current!,
      ctx = canvas.getContext('2d');
    if (!ctx || width <= 0 || height <= 0) return;
    const ratio = window.devicePixelRatio;
    canvas.width = size.width * ratio;
    canvas.height = size.height * ratio;
    ctx.scale(ratio, ratio);
    if (!series.length) return;
    const maximum = peak(series);
    const unit = 10 ** Math.floor(Math.log10(maximum / 4));
    const step = Math.ceil(maximum / 4 / unit) * unit;
    const first = series[0],
      last = series[series.length - 1];
    const old = previous.current;
    previous.current = series;
    const animate =
      old.length === series.length &&
      last.timestampMs - old.at(-1)!.timestampMs <= 2000 &&
      !matchMedia('(prefers-reduced-motion: reduce)').matches;
    // Cache the axes once per tick. Only redraw the two paths during interpolation.
    const grid = document.createElement('canvas');
    grid.width = canvas.width;
    grid.height = canvas.height;
    const g = grid.getContext('2d')!;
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
    const labels = Math.max(2, Math.min(10, Math.floor(width / 88)));
    for (let i = 0; i <= labels; i++) {
      const ms = first.timestampMs + ((last.timestampMs - first.timestampMs) * i) / labels;
      const label =
        last.timestampMs - first.timestampMs > 86400000
          ? new Date(ms).toLocaleDateString('en-GB', { month: 'short', day: 'numeric' })
          : time(ms).slice(0, 5);
      g.textAlign = i === labels ? 'right' : i === 0 ? 'left' : 'center';
      g.fillText(label, left + (width * i) / labels, size.height - 3);
    }
    const start = performance.now();
    let frame = 0;
    function render(now: number) {
      const progress = animate ? Math.min(1, Math.max(0, (now - start) / 300)) : 1;
      const mix = 1 - (1 - progress) ** 3;
      const c = ctx!;
      c.clearRect(0, 0, size.width, size.height);
      c.drawImage(grid, 0, 0, size.width, size.height);
      for (const [key, color] of traces) {
        const path = new Path2D();
        let lastY = 0;
        for (let i = 0; i <= count; i++) {
          const j = Math.round((i * (series.length - 1)) / count);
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
    }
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
            {point.activeConnections} active · {point.blockedCount} blocked
          </div>
        </>
      )}
    </div>
  );
}
