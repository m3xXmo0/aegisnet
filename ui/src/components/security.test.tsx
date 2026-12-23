// @vitest-environment jsdom
import { act, cleanup, fireEvent, render, screen, within } from '@testing-library/react';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { App } from '../App';
import { aegisApi as api } from '../api/client';
import { MockEngine } from '../api/mockEngine';
import { routes } from '../api/fixtures';
import { target } from '../api/rules';
import type { AskToConnectPrompt } from '../types/ipc';

let engine: MockEngine;
beforeEach(() => {
  // jsdom does not implement native modal presentation or canvas layout.
  HTMLDialogElement.prototype.showModal = function () {
    this.open = true;
  };
  HTMLDialogElement.prototype.close = function () {
    this.open = false;
  };
  HTMLElement.prototype.scrollTo = vi.fn();
  vi.stubGlobal(
    'ResizeObserver',
    class {
      observe() {}
      disconnect() {}
    },
  );
  vi.spyOn(HTMLCanvasElement.prototype, 'getContext').mockReturnValue(null);
  engine = new MockEngine();
  vi.spyOn(api, 'onThroughputTick').mockResolvedValue(() => {});
  vi.spyOn(api, 'onAskToConnect').mockImplementation(async (cb) => engine.prompts.subscribe(cb));
  vi.spyOn(api, 'getOverview').mockImplementation(async (range) => engine.getOverview(range));
  vi.spyOn(api, 'getSettings').mockImplementation(async () => engine.getSettings());
  vi.spyOn(api, 'updateSettings').mockImplementation(async (s) => engine.updateSettings(s));
  vi.spyOn(api, 'listFirewallRules').mockImplementation(async () => engine.listFirewallRules());
  vi.spyOn(api, 'createFirewallRule').mockImplementation(async (r) => engine.createFirewallRule(r));
  vi.spyOn(api, 'toggleFirewallRule').mockImplementation(async (id, on) =>
    engine.toggleFirewallRule(id, on),
  );
  vi.spyOn(api, 'deleteFirewallRule').mockImplementation(async (id) => engine.deleteFirewallRule(id));
  vi.spyOn(api, 'respondAskToConnect').mockResolvedValue(null);
});
afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

const button = (name: string) => screen.getByRole('button', { name });
const change = (label: string, value: string) =>
  fireEvent.change(screen.getByLabelText(label), { target: { value } });

async function open(page?: string) {
  await act(async () => {
    render(<App />);
  });
  if (page)
    await act(async () => {
      fireEvent.click(screen.getByTitle(page));
    });
}

async function create() {
  await open('Firewall (5)');
  fireEvent.click(button('New rule'));
  change('Rule name', 'Test outbound');
  return button('Create rule');
}

it('rejects malformed or ambiguous targets and invalid priorities before IPC', async () => {
  const submit = await create();
  change('Executable path', 'C:\\Tools\\tool.exe');
  for (const value of ['-1', '65536', '', '1.5', '1e3']) {
    change('Priority', value);
    fireEvent.click(submit);
    expect(screen.getByRole('alert').textContent).toMatch(/Priority/);
  }
  change('Priority', '0');
  change('Rule name', 'Rule\u0001name');
  fireEvent.click(submit);
  expect(screen.getByRole('alert').textContent).toMatch(/control/);
  change('Rule name', 'Test outbound');
  const invalid = {
    Application: ['tool.exe', 'C:\\..\\tool.exe', 'C:\\folder\\bad\u001Fname.exe'],
    Domain: [
      '999.0.0.1',
      '1.2.3',
      '0x7f.0x1',
      'https://example.com',
      '*.example.com',
      'a..com',
      'x-.com',
      'a'.repeat(64) + '.com',
    ],
    'IP / CIDR': [
      '010.0.0.1',
      '999.1.1.1',
      '1.2.3.4/33',
      '1.2.3.4/01',
      '::/129',
      'fe80::1%12',
      '::ffff:010.0.0.1',
    ],
    Port: ['0', '1.5', '-1', '1e2', '65536', '443\u0007'],
  };
  for (const [kind, inputs] of Object.entries(invalid)) {
    change('Target type', kind);
    for (const value of inputs) {
      change(kind === 'Application' ? 'Executable path' : kind, value);
      fireEvent.click(submit);
      expect(api.createFirewallRule, value).not.toHaveBeenCalled();
      expect(screen.getByRole('alert').textContent).toBeTruthy();
    }
  }
});

it.each([
  ['Domain', 'API.Example.com', { domain: 'api.example.com' }, 0],
  ['IP / CIDR', '2001:db8::/32', { remoteCidr: '2001:db8::/32' }, 65535],
  ['IP / CIDR', '192.0.2.1', { remoteIp: '192.0.2.1' }, 1],
  ['Port', '65535', { remotePort: 65535 }, 100],
] as const)('creates a validated %s rule for %s', async (kind, input, fields, priority) => {
  const submit = await create();
  change('Target type', kind);
  change(kind, input);
  change('Priority', String(priority));
  await act(async () => {
    fireEvent.click(submit);
  });
  expect(api.createFirewallRule).toHaveBeenCalledWith({
    name: 'Test outbound',
    action: 'block',
    target: target(fields),
    priority,
  });
  expect(screen.queryByRole('dialog')).toBeNull();
});

it('keeps the custom rule open when a critical process block is canceled', async () => {
  const submit = await create();
  change('Executable path', 'C:\\Windows\\System32\\LSASS.EXE');
  fireEvent.click(submit);
  expect(screen.getByRole('dialog', { name: 'Block lsass.exe?' })).toBeTruthy();
  expect(api.createFirewallRule).not.toHaveBeenCalled();
  await act(async () => {
    fireEvent.click(
      within(screen.getByRole('dialog', { name: 'Block lsass.exe?' })).getByText('Cancel'),
    );
  });
  expect(api.createFirewallRule).not.toHaveBeenCalled();
  change('Action', 'allow');
  await act(async () => {
    fireEvent.click(submit);
  });
  expect(api.createFirewallRule).toHaveBeenCalledWith(expect.objectContaining({ action: 'allow' }));
});

it('confirms quick blocks of critical processes and allows backing out', async () => {
  await open('Applications (2)');
  const block = button('Block svchost.exe');
  fireEvent.click(block);
  expect(screen.getByRole('alert').textContent).toMatch(/critical Windows process/);
  await act(async () => {
    fireEvent.click(button('Cancel'));
  });
  expect(api.createFirewallRule).not.toHaveBeenCalled();
  fireEvent.click(block);
  await act(async () => {
    fireEvent.click(button('Block anyway'));
  });
  expect(api.createFirewallRule).toHaveBeenCalledExactlyOnceWith(
    expect.objectContaining({
      action: 'block',
      target: target({ exePath: routes[4].process.exePath }),
    }),
  );
});

it('confirms re-enabling a critical block and explains the impact of deleting an enabled rule', async () => {
  const rule = engine.createFirewallRule({
    name: 'System rule',
    action: 'block',
    target: target({ exePath: 'System' }),
  });
  engine.toggleFirewallRule(rule.id, false);
  await open('Firewall (5)');
  fireEvent.click(screen.getByRole('switch', { name: rule.name }));
  expect(api.toggleFirewallRule).not.toHaveBeenCalled();
  await act(async () => {
    fireEvent.click(button('Block anyway'));
  });
  expect(api.toggleFirewallRule).toHaveBeenCalledWith(rule.id, true);
  fireEvent.click(screen.getByTitle('Delete System rule'));
  expect(screen.getByRole('alert').textContent).toMatch(/immediately change/);
  fireEvent.click(button('Cancel'));
  expect(api.deleteFirewallRule).not.toHaveBeenCalled();
  fireEvent.click(screen.getByTitle('Delete System rule'));
  await act(async () => {
    fireEvent.click(button('Delete rule'));
  });
  expect(api.deleteFirewallRule).toHaveBeenCalledExactlyOnceWith(rule.id);
});

function prompt(promptId: string, route = 0): AskToConnectPrompt {
  return { ...routes[route], promptId, createdAtMs: Date.now() };
}
it('keeps failed decisions pending, then sends scope and persistence and resets for the next prompt', async () => {
  await open();
  act(() => {
    engine.prompts.emit(prompt('first'));
    engine.prompts.emit(prompt('first'));
    engine.prompts.emit(prompt('second', 1));
  });
  vi.mocked(api.respondAskToConnect).mockRejectedValueOnce(new Error('Cannot reach firewall'));
  fireEvent.click(button('Entire app'));
  fireEvent.click(screen.getByLabelText('Remember permanently'));
  await act(async () => {
    fireEvent.click(button('Block'));
  });
  expect(screen.getByRole('dialog', { name: /2 pending/ }).textContent).toContain(
    'Cannot reach firewall',
  );
  await act(async () => {
    fireEvent.click(button('Block'));
  });
  expect(api.respondAskToConnect).toHaveBeenLastCalledWith({
    promptId: 'first',
    scope: 'app',
    remember: true,
    action: 'block',
  });
  expect(screen.getByRole('dialog', { name: /1 pending/ })).toBeTruthy();
  await act(async () => {
    fireEvent.click(button('Allow'));
  });
  expect(api.respondAskToConnect).toHaveBeenLastCalledWith({
    promptId: 'second',
    scope: 'endpoint',
    remember: false,
    action: 'allow',
  });
  expect(screen.queryByRole('dialog')).toBeNull();
});

it('keeps a critical Ask-to-Connect prompt pending until explicitly confirmed', async () => {
  await open();
  act(() => engine.prompts.emit(prompt('system', 4)));
  fireEvent.click(button('Block'));
  await act(async () => {
    fireEvent.click(button('Cancel'));
  });
  expect(api.respondAskToConnect).not.toHaveBeenCalled();
  fireEvent.click(button('Block'));
  await act(async () => {
    fireEvent.click(button('Block anyway'));
  });
  expect(api.respondAskToConnect).toHaveBeenCalledExactlyOnceWith({
    promptId: 'system',
    scope: 'endpoint',
    remember: false,
    action: 'block',
  });
  expect(screen.queryByRole('dialog')).toBeNull();
});

it('checks settings bounds, control characters and Windows or POSIX traversal before saving', async () => {
  await open('Settings');
  const save = button('Save changes');
  for (const [label, invalid, valid] of [
    ['Retention (days)', ['0', '3651', '1.5'], '3650'],
    ['Upload spike (MB/min)', ['0', '100001', '5e2'], '100000'],
    [
      'Offline GeoIP database',
      ['..\\x.mmdb', 'C:\\geo\\..\\x.mmdb', 'geo/../x.mmdb', 'geo\u0002.mmdb', 'x.db'],
      'C:\\geo\\city.mmdb',
    ],
  ] as const) {
    for (const value of invalid) {
      change(label, value);
      fireEvent.click(save);
      expect(api.updateSettings).not.toHaveBeenCalled();
      expect(screen.getByRole('alert').textContent).toBeTruthy();
    }
    change(label, valid);
  }
  await act(async () => {
    fireEvent.click(save);
  });
  expect(api.updateSettings).toHaveBeenCalledWith(
    expect.objectContaining({
      historyRetentionDays: 3650,
      uploadSpikeThresholdMbPerMin: 100000,
      geoipDbPath: 'C:\\geo\\city.mmdb',
    }),
  );
});
