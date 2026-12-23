// @vitest-environment jsdom
import { cleanup, fireEvent, render, screen } from '@testing-library/react';
import { afterEach, expect, it, vi } from 'vitest';
import { AppIcon } from './Common';
import { ErrorBoundary } from './ErrorBoundary';
import { criticalProcess } from '../api/rules';

afterEach(cleanup);

it('shows text-only error details and remounts the view on recovery', () => {
  function View({ broken }: { broken: boolean }) {
    if (broken) throw Error('Bad payload <img src=x>');
    return <p>Connected</p>;
  }
  const view = (broken: boolean) => (
    <ErrorBoundary>
      <View broken={broken} />
    </ErrorBoundary>
  );
  const onCaughtError = vi.fn();
  const { rerender } = render(view(true), { onCaughtError });
  expect(onCaughtError).toHaveBeenCalledOnce();
  const fallback = screen.getByRole('alert');
  expect(fallback.textContent).toContain('Bad payload <img src=x>');
  expect(fallback.querySelector('img')).toBeNull();
  expect(screen.getByRole('button', { name: 'Reload app' })).toBeTruthy();
  rerender(view(false));
  fireEvent.click(screen.getByRole('button', { name: 'Reconnect' }));
  expect(screen.getByText('Connected')).toBeTruthy();
  expect(screen.queryByRole('alert')).toBeNull();
});

const png =
  'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=';
const prefix = 'data:image/png;base64,';
const icon = (iconBase64: string | null) => <AppIcon app={{ name: 'tool.exe', iconBase64 }} />;

it('accepts raw and explicitly typed PNGs and falls back on decoder failure', () => {
  const { container, rerender } = render(icon(png));
  expect(container.querySelector('img')?.src).toBe(prefix + png);
  rerender(icon(prefix + png));
  const image = container.querySelector('img');
  expect(image?.src).toBe(prefix + png);
  if (image) fireEvent.error(image);
  expect(container.querySelector('img')).toBeNull();
});

it('never builds image sources from spoofed, truncated or non-canonical icons', () => {
  const svg = btoa('<svg onload="alert(1)"></svg>');
  const { container, rerender } = render(icon(null));
  for (const value of [
    'https://example.com/icon.png',
    'data:image/svg+xml;base64,' + svg,
    prefix + svg,
    'data:image/jpeg;base64,' + png,
    'data:text/html;base64,' + png,
    png.slice(0, -4),
    png.slice(0, -1),
    png + '    ',
    png.slice(0, 25) + '!' + png.slice(26),
    btoa(atob(png).slice(0, 8) + '<svg/>'),
    btoa(atob(png) + 'extra'),
    btoa(atob(png).slice(0, 16) + '\x7f' + atob(png).slice(17)),
  ]) {
    rerender(icon(value));
    expect(container.querySelector('img'), value).toBeNull();
    expect(container.querySelector('span.appIcon')).toBeTruthy();
  }
});

it('matches only critical Windows basenames regardless of case and directory separators', () => {
  for (const name of ['system', 'svchost.exe', 'lsass.exe', 'services.exe', 'wininit.exe']) {
    expect(criticalProcess('C:/Windows/System32/' + name.toUpperCase())).toBe(name);
    expect(criticalProcess('C:\\Windows\\System32\\' + name)).toBe(name);
  }
  expect(criticalProcess('System')).toBe('system');
  expect(criticalProcess('C:\\Tools\\my-svchost.exe')).toBeUndefined();
  expect(criticalProcess('C:\\system\\app.exe')).toBeUndefined();
});
