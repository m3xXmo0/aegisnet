// @vitest-environment jsdom
import { act, cleanup, fireEvent, render, screen, within } from '@testing-library/react';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { App } from '../App';
import { aegisApi as api } from '../api/client';
import { MockEngine } from '../api/mockEngine';
import { routes } from '../api/fixtures';
import { target } from '../api/rules';
import { absolute } from '../utils/format';
import type { OverviewSnapshot } from '../types/ipc';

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
  vi.spyOn(api, 'patchSettings').mockImplementation(async (p, version) =>
    engine.patchSettings(p, version),
  );
  vi.spyOn(api, 'onSettingsChanged').mockImplementation(async (cb) =>
    engine.settingsChanges.subscribe(cb),
  );
  vi.spyOn(api, 'listFirewallRules').mockImplementation(async () => engine.listFirewallRules());
  vi.spyOn(api, 'createFirewallRule').mockImplementation(async (r) => engine.createFirewallRule(r));
  vi.spyOn(api, 'applyQuickRule').mockImplementation(async (r) => engine.applyQuickRule(r));
  vi.spyOn(api, 'toggleFirewallRule').mockImplementation(async (id, on) =>
    engine.toggleFirewallRule(id, on),
  );
  vi.spyOn(api, 'deleteFirewallRule').mockImplementation(async (id) => engine.deleteFirewallRule(id));
  vi.spyOn(api, 'listPendingPrompts').mockImplementation(async () => engine.listPendingPrompts());
  vi.spyOn(api, 'respondAskToConnect').mockImplementation(async (d) => engine.respondAskToConnect(d));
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

/** Lets the backend report something about the protection. */
function report(status: Partial<OverviewSnapshot>) {
  vi.mocked(api.getOverview).mockImplementation(async (range) => ({
    ...engine.getOverview(range),
    isMockMode: false,
    ...status,
  }));
}

it.each([
  [true, 'active', 'Active', 'allow'],
  [true, 'disabled', 'Disabled', 'warn'],
  [true, 'not_elevated', 'Monitor Only — Not Elevated', 'warn'],
  [true, 'unavailable', 'WFP Unavailable', 'danger'],
  // The snapshot is older than the settings.
  [false, 'active', 'Disabled', 'warn'],
] as const)(
  'shows what Windows enforces if the switch is %s and the backend reports "%s"',
  async (firewallEnabled, enforcementStatus, label, tone) => {
    vi.mocked(api.getSettings).mockResolvedValue({ ...engine.getSettings(), firewallEnabled });
    const enforcementError = enforcementStatus === 'unavailable' ? 'The BFE service is stopped' : null;
    report({ enforcementStatus, enforcementError });
    await open('Firewall (5)');
    const sidebar = screen.getByTitle(/^Firewall: /);
    const heading = screen.getByRole('heading', { name: label });
    expect(sidebar.title).toContain(label);
    expect(within(sidebar).getByText(label)).toBeTruthy();
    for (const element of [sidebar, heading]) expect(element.className).toContain(tone);
    if (label !== 'Active') expect(document.body.textContent).not.toMatch(/\bactive\b/i);
    if (enforcementError) expect(screen.getAllByText(enforcementError)).toHaveLength(2);
  },
);

it('warns about rules that Windows does not enforce and tells the reasons', async () => {
  report({
    enforcementStatus: 'active',
    skippedRules: [
      { id: 'a', name: 'Block old tool', reason: 'the program does not exist' },
      { id: 'b', name: 'Block last week', reason: 'the rule has expired' },
    ],
  });
  await open('Firewall (5)');
  const sidebar = screen.getByTitle(/^Firewall: /);
  expect(sidebar.className).toContain('warn');
  expect(sidebar.textContent).toContain('2 rules not enforced');
  const banner = screen.getByText('Windows does not enforce these rules').closest('.banner');
  expect(banner?.textContent).toContain('Block old tool: the program does not exist');
  expect(banner?.textContent).toContain('Block last week: the rule has expired');
});

it('does not pass off the simulation as protection', async () => {
  const { id } = engine.createFirewallRule({
    name: 'Old',
    action: 'block',
    target: target({ remotePort: 1 }),
    expiresAtMs: 1,
  });
  await open('Firewall (5)');
  const sidebar = screen.getByTitle(/^Firewall: /);
  expect(sidebar.textContent).toContain('Simulated · 1 rule not enforced');
  await act(async () => {
    fireEvent.click(screen.getByRole('switch', { name: 'Old' }));
  });
  expect(engine.listFirewallRules().find((r) => r.id === id)?.enabled).toBe(false);
  expect(sidebar.textContent).toBe('ActiveSimulated');
});

it('marks expired rules', async () => {
  const day = 86400000;
  const past = Date.now() - day;
  for (const [name, expiresAtMs] of [
    ['Old', past],
    ['Soon', Date.now() + day],
    ['Forever', null],
  ] as const)
    engine.createFirewallRule({ name, action: 'block', target: target({ remotePort: 1 }), expiresAtMs });
  await open('Firewall (5)');
  const row = (name: string) => screen.getByRole('switch', { name }).closest('tr')!;
  expect(within(row('Old')).getByText('Expired').title).toBe('Since ' + absolute(past));
  expect(row('Old').className).toBe('expired');
  for (const name of ['Soon', 'Forever']) {
    expect(within(row(name)).queryByText('Expired')).toBeNull();
    expect(row(name).className).toBe('');
  }
});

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
  expect(api.applyQuickRule).not.toHaveBeenCalled();
  fireEvent.click(block);
  await act(async () => {
    fireEvent.click(button('Block anyway'));
  });
  expect(api.applyQuickRule).toHaveBeenCalledExactlyOnceWith({
    action: 'block',
    exePath: routes[4].process.exePath,
    remoteIp: null,
  });
});

it('blocks and allows a program with one click each, whatever was chosen before', async () => {
  vi.spyOn(api, 'getAppSummaries').mockImplementation(async (range) => engine.getAppSummaries(range));
  await open('Applications (2)');
  for (const action of ['Block', 'Allow', 'Block', 'Allow']) {
    await act(async () => {
      fireEvent.click(button(action + ' chrome.exe'));
    });
    expect(screen.getByRole('status').textContent).toBe(action + ' chrome.exe · Rule saved');
  }
  expect(engine.verdict(routes[0]).action).toBe('allow');
  const { exePath } = routes[0].process;
  const rules = engine.listFirewallRules().filter((r) => r.target.exePath === exePath);
  expect(rules.map((r) => [r.action, r.enabled])).toEqual([
    ['block', false],
    ['allow', true],
  ]);
});

it('shows older connections as soon as they are loaded', async () => {
  const [row] = engine.getConnections();
  const log = Array.from({ length: 520 }, (_, i) => ({ ...row, id: 'r' + i }));
  vi.spyOn(api, 'getConnections').mockImplementation(async ({ limit = 0, offset = 0 }) =>
    log.slice(offset, offset + limit),
  );
  await open('Connections (3)');
  const rows = () => document.querySelectorAll('tbody tr').length;
  for (let shown = 100; shown < 500; shown += 100) {
    expect(rows()).toBe(shown);
    fireEvent.click(screen.getByText('Show more'));
  }
  expect(rows()).toBe(500);
  await act(async () => {
    fireEvent.click(screen.getByText('Load older records'));
  });
  expect(rows()).toBe(520);
  expect(screen.queryByText('Load older records')).toBeNull();
});

it('lists every unread alert, however old', async () => {
  for (let i = 0; i < 430; i++) engine.simulateAnomaly(0);
  for (const { id } of engine.listAnomalies(200)) engine.acknowledgeAnomaly(id);
  vi.spyOn(api, 'listAnomalies').mockImplementation(async (...args) => engine.listAnomalies(...args));
  await open('Anomalies (6)');
  const cards = () => document.querySelectorAll('.alertCard').length;
  const main = within(screen.getByRole('main'));
  const click = (label: string) => act(async () => void fireEvent.click(main.getByText(label)));
  await click('Unread');
  expect(api.listAnomalies).toHaveBeenLastCalledWith(200, 0, true);
  expect(cards()).toBe(200);
  await click('Load older alerts');
  expect(api.listAnomalies).toHaveBeenLastCalledWith(200, 200, true);
  expect(cards()).toBe(233);
  expect(screen.queryByText('Load older alerts')).toBeNull();
  await click('All');
  expect(api.listAnomalies).toHaveBeenLastCalledWith(200, 0, false);
  expect(cards()).toBe(200);
});

it('blocks an address for all programs from the connection log', async () => {
  await open('Connections (3)');
  const block = screen.getAllByTitle(/^Block IP · /)[0];
  await act(async () => {
    fireEvent.click(block);
  });
  const remoteIp = block.title.replace('Block IP · ', '');
  expect(api.applyQuickRule).toHaveBeenCalledExactlyOnceWith({
    action: 'block',
    exePath: null,
    remoteIp,
  });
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

/** Raises prompts for connections of unknown programs. */
async function openWithPrompts(...numbers: number[]) {
  engine.patchSettings({ askToConnectEnabled: true }, 0);
  await open();
  return act(async () => numbers.map((n) => engine.simulateAsk(routes[n]).promptId));
}
it('keeps failed decisions pending, then sends scope and persistence and resets for the next prompt', async () => {
  const [first, second] = await openWithPrompts(0, 6);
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
    promptId: first,
    scope: 'app',
    remember: true,
    action: 'block',
  });
  expect(screen.getByRole('dialog', { name: /1 pending/ })).toBeTruthy();
  await act(async () => {
    fireEvent.click(button('Allow'));
  });
  expect(api.respondAskToConnect).toHaveBeenLastCalledWith({
    promptId: second,
    scope: 'endpoint',
    remember: false,
    action: 'allow',
  });
  expect(screen.queryByRole('dialog')).toBeNull();
});

it('keeps a critical Ask-to-Connect prompt pending until explicitly confirmed', async () => {
  const [promptId] = await openWithPrompts(11);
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
    promptId,
    scope: 'endpoint',
    remember: false,
    action: 'block',
  });
  expect(screen.queryByRole('dialog')).toBeNull();
});

it('never gets stuck on a prompt that has been settled elsewhere', async () => {
  await openWithPrompts(0, 6);
  // Not even if the backend does not come up with the remaining ones.
  vi.mocked(api.listPendingPrompts).mockReturnValue(new Promise(() => {}));
  vi.mocked(api.respondAskToConnect).mockRejectedValueOnce(
    Object.assign(new Error('ask-to-connect prompt x not found'), { code: 'PROMPT_NOT_FOUND' }),
  );
  await act(async () => {
    fireEvent.click(button('Allow'));
  });
  const next = screen.getByRole('dialog', { name: /1 pending/ });
  expect(next.textContent).toContain('ollama.exe');
  expect(next.textContent).toContain('This request has already been settled.');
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
      expect(api.patchSettings).not.toHaveBeenCalled();
      expect(screen.getByRole('alert').textContent).toBeTruthy();
    }
    change(label, valid);
  }
  await act(async () => {
    fireEvent.click(save);
  });
  expect(api.patchSettings).toHaveBeenCalledExactlyOnceWith(
    {
      historyRetentionDays: 3650,
      uploadSpikeThresholdMbPerMin: 100000,
      geoipDbPath: 'C:\\geo\\city.mmdb',
    },
    0,
  );
});

it('saves only what was edited and keeps changes made in the tray meanwhile', async () => {
  await open('Settings');
  const firewall = () => screen.getAllByRole('switch', { name: 'Firewall' });
  const states = () => firewall().map((s) => s.getAttribute('aria-checked'));
  // Taken back again, so it must not count as an edit.
  fireEvent.click(firewall()[1]);
  expect(states()).toEqual(['true', 'false']);
  fireEvent.click(firewall()[1]);
  fireEvent.click(screen.getByRole('switch', { name: 'Alert on new countries' }));
  change('Retention (days)', '30');
  await act(async () => void engine.patchSettings({ firewallEnabled: false }, 0));
  expect(states()).toEqual(['false', 'false']);
  await act(async () => {
    fireEvent.click(button('Save changes'));
  });
  expect(api.patchSettings).toHaveBeenCalledExactlyOnceWith(
    { alertOnNewCountry: false, historyRetentionDays: 30 },
    1,
  );
  expect(engine.getSettings()).toMatchObject({ firewallEnabled: false, historyRetentionDays: 30 });
});

it('switches the firewall from the sidebar without touching other settings', async () => {
  await open();
  await act(async () => {
    fireEvent.click(screen.getByRole('switch', { name: 'Firewall' }));
  });
  expect(api.patchSettings).toHaveBeenCalledExactlyOnceWith({ firewallEnabled: false }, 0);
  expect(screen.getByTitle(/^Firewall: Disabled/)).toBeTruthy();
});
