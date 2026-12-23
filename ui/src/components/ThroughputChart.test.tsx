// @vitest-environment jsdom
import { act, cleanup, render } from '@testing-library/react';
import { afterEach, expect, it, vi } from 'vitest';
import { ThroughputChart } from './ThroughputChart';

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

it('reuses the grid while time slides and invalidates on span, scale, size or pixel ratio changes', () => {
  let resize: (width: number) => void;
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
