// @vitest-environment jsdom
import { act, cleanup, fireEvent, render, screen } from '@testing-library/react';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { ThroughputChart } from './ThroughputChart';

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

let resize: (width: number) => void;
beforeEach(() => {
  vi.stubGlobal(
    'ResizeObserver',
    class {
      constructor(callback: ResizeObserverCallback) {
        resize = (width) =>
          callback([{ contentRect: { width, height: 200 } } as ResizeObserverEntry], this);
      }
      observe() {
        resize(600);
      }
      unobserve() {}
      disconnect() {}
    },
  );
});

it('counts the blocks since the previous point, no matter how many samples a point stands for', () => {
  vi.spyOn(HTMLCanvasElement.prototype, 'getContext').mockReturnValue(null);
  const chart = (samples: number, interval: number, blocks: Record<number, number>) => (
    <ThroughputChart
      series={Array.from({ length: samples }, (_, i) => ({
        timestampMs: i * interval,
        downloadBps: 1,
        uploadBps: 1,
        activeConnections: 7,
        blockedCount: blocks[i] ?? 0,
      }))}
    />
  );
  const { rerender } = render(chart(3, 3600000, { 0: 4, 1: 5, 2: 6 }));
  const canvas = screen.getByLabelText('Download and upload speed over time');
  /** The plot is 506 px wide and starts at 76 px. */
  function blocksAt(share: number) {
    const move = new MouseEvent('pointermove', { bubbles: true });
    Object.defineProperty(move, 'offsetX', { value: 76 + 506 * share });
    fireEvent(canvas, move);
    return screen.getByText(/ blocked in this interval/).textContent;
  }
  // History: every sample is a point of its own.
  expect([0, 0.5, 1].map(blocksAt)).toEqual([
    '4 blocked in this interval',
    '5 blocked in this interval',
    '6 blocked in this interval',
  ]);
  // Live: 101 steps for 1010 seconds, so a point stands for the last ten samples.
  rerender(chart(1011, 1000, { 0: 1, 1: 2, 7: 3, 10: 4, 11: 5, 1010: 6 }));
  expect([0, 1 / 101, 2 / 101, 3 / 101, 1].map(blocksAt)).toEqual([
    '1 blocked in this interval',
    '9 blocked in this interval',
    '5 blocked in this interval',
    '0 blocked in this interval',
    '6 blocked in this interval',
  ]);
});

it('reuses the grid while time slides and invalidates on span, scale, size or pixel ratio changes', () => {
  vi.stubGlobal('matchMedia', () => ({ matches: true }));
  vi.stubGlobal(
    'Path2D',
    class {
      moveTo() {}
      bezierCurveTo() {}
      lineTo() {}
      closePath() {}
    },
  );
  const drawImage = vi.fn(),
    fillText = vi.fn();
  vi.spyOn(HTMLCanvasElement.prototype, 'getContext').mockImplementation(function (
    this: HTMLCanvasElement,
  ) {
    return {
      canvas: this,
      drawImage,
      fillText,
      setTransform() {},
      clearRect() {},
      setLineDash() {},
      scale() {},
      beginPath() {},
      moveTo() {},
      lineTo() {},
      stroke() {},
      arc() {},
      fill() {},
      createLinearGradient: () => ({ addColorStop() {} }),
    } as unknown as CanvasRenderingContext2D;
  });
  const chart = (start: number, span = 1000, downloadBps = 10) => (
    <ThroughputChart
      series={[start, start + span].map((timestampMs) => ({
        timestampMs,
        downloadBps,
        uploadBps: 1,
        activeConnections: 2,
        blockedCount: 0,
      }))}
    />
  );
  const { rerender } = render(chart(0));
  const layers = () => new Set(drawImage.mock.calls.map(([layer]) => layer)).size;
  expect(layers()).toBe(1);
  fillText.mockClear();
  rerender(chart(1000));
  expect(fillText).not.toHaveBeenCalled();
  rerender(chart(60000));
  expect(fillText).toHaveBeenCalled();
  expect(layers()).toBe(1);
  rerender(chart(60000, 2000));
  expect(layers()).toBe(2);
  rerender(chart(60000, 2000, 1000));
  expect(layers()).toBe(3);
  act(() => resize(700));
  expect(layers()).toBe(4);
  vi.stubGlobal('devicePixelRatio', 2);
  rerender(chart(61000, 2000, 1000));
  expect(layers()).toBe(5);
});
