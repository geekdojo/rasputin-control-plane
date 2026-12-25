// The DOM must exist before react-dom loads: keep this import first.
import { button, click, json, render, settle, stubFetch, stubWebSocket, type, type Call, type Route } from './dom';
import { ADMIN_OPS } from './me-fixtures';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { readdirSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { afterEach, describe, test } from 'node:test';
import { act, type ComponentType, type ReactNode } from 'react';
// Non-public Next paths, as in test/authed-layout.test.tsx (F-1005-32): Next
// publishes no way to give a test its router or pathname; if an upgrade moves
// these modules, the test build fails until the imports are updated.
import { AppRouterContext, type AppRouterInstance } from 'next/dist/shared/lib/app-router-context.shared-runtime';
import { PathnameContext, SearchParamsContext } from 'next/dist/shared/lib/hooks-client-context.shared-runtime';
import AuthedLayout from '../app/(authed)/layout';
import ProfilePage from '../app/(authed)/profile/page';
import SettingsLayout from '../app/(authed)/settings/layout';
import type { CurrentUser } from '../lib/auth';
import { MeContext } from '../lib/me-context';
import SettingsPage from '../app/(authed)/settings/page';
import SettingsAccountsPage from '../app/(authed)/settings/accounts/page';
import SettingsClusterPage from '../app/(authed)/settings/cluster/page';
import SettingsNodeAccessPage from '../app/(authed)/settings/node-access/page';
import SetupPage from '../app/(authed)/setup/page';
import MetricsPage from '../app/(authed)/metrics/page';
import FirewallLayout from '../app/(authed)/firewall/layout';
import MeshLayout from '../app/(authed)/mesh/layout';
import StorageLayout from '../app/(authed)/storage/layout';
import { SETTINGS_SECTIONS, SETTINGS_TABS, settingsHref, type SettingsTab } from '../components/settings/routes';
import { AddNodeWizard } from '../components/AddNodeWizard';
import { ContainersTab } from '../components/obs/ContainersTab';
import { IDSAlertsTab } from '../components/obs/IDSAlertsTab';
import { LogsTab } from '../components/obs/LogsTab';
import { NodeDetailDrawer } from '../components/obs/NodeDetailDrawer';
import { PRE_UPDATE_PROMPT } from '../lib/bridge';
import type { Node } from '../lib/types';
import { scanSource } from './console-scan';
import { forbiddenList, UI_ROOT } from './forbidden-list';
import { accountsRoute, apiState } from './accounts-harness';
import { ME_PROFILE, profileRoute } from './profile-fixtures';

// geekdojo/geekdojo-brain#1019 (Settings splits into tabs: ACCOUNTS, added by
// #1020, CLUSTER and NODE ACCESS) and geekdojo/geekdojo-brain#242 (a mode
// change updates the side nav without a reload): TC-1019-01 to TC-1019-08 and
// TC-1019-12 to TC-1019-17. Profile, with APPEARANCE and the pre-update
// prompt, left Settings for /profile (geekdojo/geekdojo-brain#319), and bare
// /settings replaces itself with /settings/cluster. Every render and click
// goes through test/dom.ts, which runs the forbidden-words DOM scan
// (TC-1019-17).

const cleanups: Array<() => Promise<void> | void> = [];
afterEach(async () => {
  while (cleanups.length) await cleanups.pop()?.();
});

const ME: CurrentUser = { sub: 's', name: 'b-1', roles: ['admin'], operations: ADMIN_OPS, roleNames: [{ id: 'admin', name: 'Administrator' }] };

function setupState(over: Record<string, unknown> = {}) {
  return {
    steps: [],
    completed: true,
    installName: 'old-name',
    hasUsers: true,
    trustConfigured: true,
    mode: 'router',
    firewallCapable: true,
    ...over,
  };
}

const NODES = [{ id: 'n1', role: 'controlplane', hostname: 'n1', agentVersion: 'x', firstSeen: '', lastSeen: '' }];
const BACKENDS = [
  { kind: 'mock', label: 'Mock', status: 'available' },
  { kind: 'bitscope', label: 'BitScope', status: 'available' },
  { kind: 'turingpi', label: 'Turing Pi', status: 'available' },
];

/** The api the three tabs read, with `over` tried first. Unknown paths get 404. */
function api(over?: Route): Route {
  return (c) => {
    const o = over?.(c);
    if (o) return o;
    const u = c.url;
    if (u.endsWith('/api/auth/me')) return json(200, ME);
    if (u.endsWith('/api/setup/state')) return json(200, setupState());
    if (u.endsWith('/api/settings/dns-forwarding'))
      return json(200, { enabled: false, upstream: '', effectiveUpstream: '', fellBack: false });
    if (u.endsWith('/api/obs/status')) return json(200, { enabled: false, state: 'off', healthy: false });
    if (u.endsWith('/api/enroll/operator-key')) return json(200, { key: '', captured: false, ignoredKeys: 0 });
    if (u.endsWith('/api/console/root-password')) return json(200, { set: false, nodes: [] });
    if (u.endsWith('/api/bmc/backends')) return json(200, BACKENDS);
    if (u.endsWith('/api/bmc/config')) return json(200, { backend: '' });
    if (u.endsWith('/api/nodes')) return json(200, NODES);
    if (u.endsWith('/api/alerts') || /\/api\/jobs(\?|$)/.test(u)) return json(200, []);
    // The ACCOUNTS tab's reads (geekdojo/geekdojo-brain#1020).
    return accountsRoute(apiState())(c);
  };
}

/** Records router navigation instead of performing it. */
function fakeRouter(): { router: AppRouterInstance; navigated: string[] } {
  const navigated: string[] = [];
  const noop = () => {};
  const router = {
    back: noop,
    forward: noop,
    refresh: noop,
    prefetch: noop,
    push: (to: string) => navigated.push(`push ${to}`),
    replace: (to: string) => navigated.push(`replace ${to}`),
  } as unknown as AppRouterInstance;
  return { router, navigated };
}

const PAGES: Record<string, ComponentType> = {
  '/settings': SettingsPage,
  '/settings/accounts': SettingsAccountsPage,
  '/settings/cluster': SettingsClusterPage,
  '/settings/node-access': SettingsNodeAccessPage,
};

/** Renders the router contexts at `location` around `ui`, over `route`. */
async function mountAt(location: string, route: Route, ui: ReactNode) {
  const pathname = location.split('#')[0];
  window.history.replaceState(null, '', location);
  cleanups.push(() => window.history.replaceState(null, '', '/'));
  const calls = stubFetch(route);
  cleanups.push(calls.restore);
  const nav = fakeRouter();
  const r = await render(
    <AppRouterContext.Provider value={nav.router}>
      <PathnameContext.Provider value={pathname}>
        <SearchParamsContext.Provider value={new URLSearchParams()}>{ui}</SearchParamsContext.Provider>
      </PathnameContext.Provider>
    </AppRouterContext.Provider>,
  );
  cleanups.push(r.unmount);
  return { r, calls: calls.calls, navigated: nav.navigated, text: () => r.container.textContent ?? '' };
}

/** A Settings tab under the real settings layout, optionally inside the real signed-in layout. */
async function mountTab(location: string, route: Route = api(), opts: { authed?: boolean } = {}) {
  const Page = PAGES[location.split('#')[0]];
  const tab = (
    <SettingsLayout>
      <Page />
    </SettingsLayout>
  );
  // The signed-in layout provides me; a standalone mount provides the same
  // admin me, so the strip shows every tab (geekdojo/geekdojo-brain#1022).
  return mountAt(
    location,
    route,
    opts.authed ? <AuthedLayout>{tab}</AuthedLayout> : <MeContext.Provider value={ME}>{tab}</MeContext.Provider>,
  );
}

const ALL_ANCHORS = Object.values(SETTINGS_SECTIONS).flat();

/** The section anchor ids rendered under root, in document order. */
function anchorsIn(root: ParentNode): string[] {
  return Array.from(root.querySelectorAll('[id]'))
    .map((e) => e.id)
    .filter((id) => ALL_ANCHORS.includes(id));
}

/** The elements of one section: from its label up to the next section's label. */
function section(root: HTMLElement, id: string): Element[] {
  const all = Array.from(root.querySelectorAll('*'));
  const start = all.findIndex((e) => e.id === id);
  assert.ok(start >= 0, `no section #${id}`);
  const rest = all.slice(start + 1);
  const end = rest.findIndex((e) => ALL_ANCHORS.includes(e.id));
  return end < 0 ? rest : rest.slice(0, end);
}

/** The text of one section. */
function sectionText(root: HTMLElement, id: string): string {
  const els = section(root, id);
  // Only the outermost elements, so nested text is not counted twice.
  return els
    .filter((e) => !els.includes(e.parentElement as Element))
    .map((e) => e.textContent ?? '')
    .join(' ');
}

/** The one button in a section whose text or aria-label is `name`. */
function sectionButton(root: HTMLElement, id: string, name: string): HTMLButtonElement {
  const found = section(root, id).find(
    (e) =>
      e.tagName === 'BUTTON' &&
      (e.getAttribute('aria-label') === name || (e.textContent ?? '').trim() === name),
  );
  if (!found) throw new Error(`no button named ${name} in #${id}`);
  return found as HTMLButtonElement;
}

/** The section's toggle (EnabledToggle reads ON or OFF). */
function sectionToggle(root: HTMLElement, id: string): HTMLButtonElement {
  const found = section(root, id).find((e) => e.tagName === 'BUTTON' && /^(ON|OFF)$/.test((e.textContent ?? '').trim()));
  if (!found) throw new Error(`no toggle in #${id}`);
  return found as HTMLButtonElement;
}

/** True when a <p> in the section reads exactly `sentence`. */
function sectionShows(root: HTMLElement, id: string, sentence: string): boolean {
  return section(root, id).some((e) => e.tagName === 'P' && (e.textContent ?? '').trim() === sentence);
}

/** The confirm dialog's button. */
function confirmButton(name: string): HTMLButtonElement {
  const dialog = document.querySelector('[role="dialog"]');
  assert.ok(dialog, 'no confirm dialog is open');
  return button(dialog, name);
}

/** No request URL, status arrow or bare status code reaches the screen. */
function assertNoPlumbing(text: string): void {
  assert.ok(!text.includes('→'), `an arrow is shown: ${text}`);
  assert.ok(!text.includes('/api/'), `a request path is shown: ${text}`);
  // "roughly 500 MB" is the metrics section's own copy, not a status.
  assert.ok(!/(^|\D)500(?!\s*MB)/.test(text), `a status code is shown: ${text}`);
}

function isSentence(s: string): boolean {
  return /^[A-Z].*\.$/.test(s);
}

const writes = (calls: Call[], suffix: string) => calls.filter((c) => c.method !== 'GET' && c.url.endsWith(suffix));

describe('TC-1019-01 every section is in its home, on the three tabs (ACCOUNTS added by #1020)', () => {
  const homes: Record<string, string[]> = {
    '/settings/accounts': ['people'],
    '/settings/cluster': ['name', 'deployment-mode', 'network-dns', 'metrics-and-logs'],
    '/settings/node-access': ['console-root-password', 'ssh-key', 'bmc'],
  };

  for (const [route, ids] of Object.entries(homes)) {
    test(`${route} holds ${ids.join(', ')} and the strip reads ACCOUNTS, CLUSTER, NODE ACCESS`, async () => {
      const { r } = await mountTab(route);
      assert.deepEqual(anchorsIn(r.container), ids);
      const tabs = Array.from(r.container.querySelectorAll('nav[aria-label="Settings"] a')).map((a) =>
        (a.textContent ?? '').trim(),
      );
      assert.deepEqual(tabs, ['ACCOUNTS', 'CLUSTER', 'NODE ACCESS']);
    });
  }

  test('bare /settings holds no section and replaces itself with /settings/cluster', async () => {
    const { r, navigated } = await mountTab('/settings');
    assert.deepEqual(anchorsIn(r.container), []);
    assert.ok(!r.container.querySelector('#appearance'), 'APPEARANCE is still on /settings');
    assert.deepEqual(navigated, ['replace /settings/cluster']);
  });

  test('no section appears on more than one tab', () => {
    const seen = Object.values(homes).flat();
    assert.equal(new Set(seen).size, seen.length);
    assert.deepEqual(new Set(seen), new Set(ALL_ANCHORS));
  });
});

describe('TC-1019-02 no Settings tab holds the pre-update prompt or manages passkeys (both are on /profile)', () => {
  for (const route of Object.keys(PAGES)) {
    test(`${route} shows no pre-update prompt, even to a pre-update session`, async () => {
      // The signed-in layout reads this me, as a real session would.
      const { text } = await mountTab(
        route,
        api(({ url }) => (url.endsWith('/api/auth/me') ? json(200, { ...ME, preUpdate: { needsPassword: true } }) : undefined)),
        { authed: true },
      );
      assert.ok(!text().includes(PRE_UPDATE_PROMPT));
    });
  }

  for (const route of Object.keys(PAGES)) {
    test(`${route} has no passkey UI and calls no register route`, async () => {
      const { calls, text } = await mountTab(route);
      assert.ok(!/PASSKEYS/.test(text()));
      assert.ok(!text().includes('ADD PASSKEY'));
      assert.ok(!calls.some((c) => c.url.includes('/api/auth/register/')));
    });
  }
});

/** Every non-test source file under dir, relative to ui/. */
function sources(dir: string): string[] {
  const out: string[] = [];
  for (const ent of readdirSync(path.join(UI_ROOT, dir), { withFileTypes: true })) {
    const rel = path.join(dir, ent.name);
    if (ent.isDirectory()) out.push(...sources(rel));
    else if (/\.tsx?$/.test(ent.name) && !/\.test\.tsx?$/.test(ent.name)) out.push(rel);
  }
  return out;
}

describe('TC-1019-03 every Settings link resolves to a tab and an anchor that renders', () => {
  test('every /settings literal and settingsHref call in app/ and components/ resolves', () => {
    const links: Array<{ file: string; href: string }> = [];
    let helperCalls = 0;
    for (const file of [...sources('app'), ...sources('components')]) {
      const src = readFileSync(path.join(UI_ROOT, file), 'utf8');
      for (const m of src.matchAll(/(['"`])(\/settings[^'"`]*)\1/g)) links.push({ file, href: m[2] });
      for (const m of src.matchAll(/settingsHref\(\s*'([^']+)'\s*(?:,\s*'([^']+)'\s*)?\)/g)) {
        helperCalls++;
        links.push({ file, href: settingsHref(m[1] as SettingsTab, m[2] as never) });
      }
    }
    assert.ok(helperCalls >= 1, 'the Metrics CTA is built with settingsHref');
    assert.ok(links.length >= 2, 'the side nav link and the Metrics CTA are both found');
    const hrefs = SETTINGS_TABS.map((t) => t.href);
    for (const { file, href } of links) {
      const [p, anchor] = href.split('#');
      // Bare /settings (the side nav's Settings link) is the entry point that
      // replaces itself with /settings/cluster (TC-1019-01); it takes no anchor.
      if (p === '/settings') {
        assert.equal(anchor, undefined, `${file}: ${href} anchors into /settings, which holds no section`);
        continue;
      }
      assert.ok(hrefs.includes(p), `${file}: ${href} is not a Settings tab`);
      if (anchor) assert.ok(SETTINGS_SECTIONS[p].includes(anchor), `${file}: #${anchor} is not on ${p}`);
    }
  });

  for (const [route, ids] of Object.entries(SETTINGS_SECTIONS)) {
    test(`every anchor listed for ${route} renders there`, async () => {
      const { r } = await mountTab(route);
      for (const id of ids) assert.ok(r.container.querySelector(`#${id}`), `#${id} is missing on ${route}`);
    });
  }

  test("the Metrics page's MANAGE IN SETTINGS link is /settings/cluster#metrics-and-logs", async () => {
    const { r } = await mountAt('/metrics', api(), <MetricsPage />);
    const cta = Array.from(r.container.querySelectorAll('a')).find((a) => (a.textContent ?? '').includes('MANAGE IN SETTINGS'));
    assert.ok(cta, 'the off-state CTA rendered');
    assert.equal(cta.getAttribute('href'), '/settings/cluster#metrics-and-logs');
  });
});

describe('TC-1019-04 the tab list is the same in every build, and no tab is empty (C21)', () => {
  test('SETTINGS_TABS loads identically under NODE_ENV development and production', () => {
    const mod = path.join(__dirname, '..', 'components', 'settings', 'routes.js');
    const load = (env: 'development' | 'production') =>
      execFileSync(process.execPath, ['-e', `process.stdout.write(JSON.stringify(require(${JSON.stringify(mod)}).SETTINGS_TABS))`], {
        env: { ...process.env, NODE_ENV: env },
      }).toString();
    const dev = load('development');
    assert.equal(dev, load('production'));
    assert.deepEqual(JSON.parse(dev), [
      { label: 'ACCOUNTS', href: '/settings/accounts' },
      { label: 'CLUSTER', href: '/settings/cluster' },
      { label: 'NODE ACCESS', href: '/settings/node-access' },
    ]);
  });

  for (const t of SETTINGS_TABS) {
    test(`${t.label} renders at least one section`, async () => {
      const { r } = await mountTab(t.href);
      assert.ok(anchorsIn(r.container).length >= 1);
    });
  }
});

/** The pick → confirm path of the deployment-mode section. */
async function switchMode(r: { container: HTMLElement }, label: string): Promise<void> {
  const card = section(r.container, 'deployment-mode').find(
    (e) => e.tagName === 'BUTTON' && (e.textContent ?? '').includes(label),
  );
  assert.ok(card, `no mode card ${label}`);
  await click(card);
  await click(confirmButton('SWITCH MODE'));
}

const firewallLink = (root: ParentNode) => root.querySelector('a[href="/firewall"]');

describe('TC-1019-05 #242: a mode change updates the side nav without a reload', () => {
  test('router → lan_peer drops Firewall, and back to router restores it, from the POST reply alone', async () => {
    let mode = 'router';
    const { r, calls, navigated } = await mountTab(
      '/settings/cluster',
      api(({ url, method, body }) => {
        if (url.endsWith('/api/setup/mode') && method === 'POST') {
          mode = JSON.parse(body ?? '{}').mode;
          return json(200, setupState({ mode }));
        }
        if (url.endsWith('/api/setup/state')) return json(200, setupState({ mode: 'router' }));
        return undefined;
      }),
      { authed: true },
    );
    assert.ok(firewallLink(r.container), 'Firewall is in the side nav in router mode');

    let before = calls.length;
    await switchMode(r, 'Join my existing network');
    assert.equal(mode, 'lan_peer');
    assert.ok(!firewallLink(r.container), 'Firewall left the side nav');
    let after = calls.slice(before);
    assert.equal(after.filter((c) => c.url.endsWith('/api/setup/state')).length, 0, 'the state was re-read');

    before = calls.length;
    await switchMode(r, 'Rasputin runs my internet connection');
    assert.equal(mode, 'router');
    assert.ok(firewallLink(r.container), 'Firewall came back');
    after = calls.slice(before);
    assert.equal(after.filter((c) => c.url.endsWith('/api/setup/state')).length, 0, 'the state was re-read');
    assert.deepEqual(navigated, [], 'the page navigated');
  });
});

describe('TC-1019-06 #242 failure path: a failed write publishes nothing', () => {
  for (const [name, reply, shown] of [
    ['a bodyless 500', () => json(500), "The deployment mode wasn't changed."],
    ['a 412 with a sentence', () => json(412, { error: 'Register a firewall node first.' }), 'Register a firewall node first.'],
  ] as const) {
    test(name, async () => {
      const { r } = await mountTab(
        '/settings/cluster',
        api(({ url, method }) => (url.endsWith('/api/setup/mode') && method === 'POST' ? reply() : undefined)),
        { authed: true },
      );
      await switchMode(r, 'Join my existing network');
      assert.ok(firewallLink(r.container), 'Firewall is still in the side nav');
      assert.ok(sectionShows(r.container, 'deployment-mode', shown), sectionText(r.container, 'deployment-mode'));
      assert.ok(sectionText(r.container, 'deployment-mode').includes('Currently: Rasputin runs my internet connection.'));
    });
  }
});

const nameInput = (root: HTMLElement) => root.querySelector('#name ~ form input, form input[aria-label="Cluster name"]') as HTMLInputElement;

describe('TC-1019-07 NAME renames the cluster in the top bar, through the shared form', () => {
  test('saving new-name shows it in the top bar with no reload and no state re-read', async () => {
    const { r, calls, navigated, text } = await mountTab(
      '/settings/cluster',
      api(({ url, method }) =>
        url.endsWith('/api/setup/install-name') && method === 'POST' ? json(200, setupState({ installName: 'new-name' })) : undefined,
      ),
      { authed: true },
    );
    assert.ok(text().includes('old-name'), 'the top bar shows the current name');
    assert.ok(!text().includes('new-name'));
    const before = calls.length;
    await type(nameInput(r.container), 'new-name');
    await click(sectionButton(r.container, 'name', 'SAVE'));
    const post = writes(calls, '/api/setup/install-name');
    assert.equal(post.length, 1);
    assert.deepEqual(JSON.parse(post[0].body ?? '{}'), { name: 'new-name' });
    // The input's value is not text, so this is the top bar.
    assert.ok(text().includes('new-name'), 'the top bar shows the new name');
    assert.equal(calls.slice(before).filter((c) => c.url.endsWith('/api/setup/state')).length, 0);
    assert.deepEqual(navigated, []);
  });

  test('an empty or whitespace-only name leaves SAVE disabled and sends nothing', async () => {
    const { r, calls } = await mountTab('/settings/cluster');
    for (const v of ['', '   ']) {
      await type(nameInput(r.container), v);
      const save = sectionButton(r.container, 'name', 'SAVE');
      assert.equal(save.disabled, true, JSON.stringify(v));
      await click(save);
    }
    assert.equal(writes(calls, '/api/setup/install-name').length, 0);
  });

  for (const [name, reply, shown] of [
    ['a 400 with a sentence', () => json(400, { error: 'That name is too long.' }), 'That name is too long.'],
    ['a bodyless 500', () => json(500), "The cluster name wasn't saved."],
  ] as const) {
    test(`${name} shows its sentence`, async () => {
      const { r } = await mountTab(
        '/settings/cluster',
        api(({ url, method }) => (url.endsWith('/api/setup/install-name') && method === 'POST' ? reply() : undefined)),
      );
      await type(nameInput(r.container), 'new-name');
      await click(sectionButton(r.container, 'name', 'SAVE'));
      assert.ok(sectionShows(r.container, 'name', shown), sectionText(r.container, 'name'));
    });
  }

  test("the setup wizard's name step is the same form and saves through the same POST", async () => {
    const { r, calls } = await mountAt(
      '/setup',
      api(({ url, method }) => {
        if (url.endsWith('/api/setup/state'))
          return json(200, setupState({ completed: false, steps: [{ id: 'install_name', title: 'Name', done: false, required: true }] }));
        if (url.endsWith('/api/setup/install-name') && method === 'POST') return json(200, setupState({ installName: 'wiz' }));
        return undefined;
      }),
      <SetupPage />,
    );
    const input = r.container.querySelector('input[aria-label="Cluster name"]') as HTMLInputElement;
    assert.ok(input, 'the wizard renders InstallNameForm');
    assert.equal(input.placeholder, 'rasputin-home');
    await type(input, 'wiz');
    await click(button(r.container, 'SAVE'));
    const post = writes(calls, '/api/setup/install-name');
    assert.equal(post.length, 1);
    assert.deepEqual(JSON.parse(post[0].body ?? '{}'), { name: 'wiz' });
  });
});

describe('TC-1019-08 tab strips are labelled navigation and mark the current tab', () => {
  test('the Settings strip marks only the current tab', async () => {
    for (const [route, current] of [
      ['/settings/accounts', 'ACCOUNTS'],
      ['/settings/cluster', 'CLUSTER'],
      ['/settings/node-access', 'NODE ACCESS'],
    ] as const) {
      const { r } = await mountTab(route);
      const nav = r.container.querySelector('nav[aria-label="Settings"]');
      assert.ok(nav, route);
      const marked = Array.from(nav.querySelectorAll('[aria-current="page"]')).map((a) => (a.textContent ?? '').trim());
      assert.deepEqual(marked, [current], route);
      await cleanups.pop()?.();
    }
  });

  for (const [name, Layout, at, label] of [
    ['firewall', FirewallLayout, '/firewall', 'Firewall'],
    ['mesh', MeshLayout, '/mesh', 'Mesh'],
    ['storage', StorageLayout, '/storage', 'Storage'],
  ] as const) {
    test(`the ${name} layout's strip is a labelled nav`, async () => {
      const { r } = await mountAt(at, api(), <Layout>{<p>PAGE</p>}</Layout>);
      const nav = r.container.querySelector(`nav[aria-label="${label}"]`);
      assert.ok(nav, `no nav labelled ${label}`);
      assert.equal(nav.querySelectorAll('[aria-current="page"]').length, 1);
    });
  }
});

// A WebSocket the test drives: it opens and delivers frames when told to.
class DrivenSocket {
  static all: DrivenSocket[] = [];
  onopen: (() => void) | null = null;
  onmessage: ((m: { data: string }) => void) | null = null;
  onclose: (() => void) | null = null;
  onerror: (() => void) | null = null;
  closed = false;
  constructor(readonly url: string) {
    DrivenSocket.all.push(this);
  }
  close(): void {
    this.closed = true;
  }
}

function driveSockets(): () => DrivenSocket {
  const g = globalThis as unknown as { WebSocket: unknown };
  const real = g.WebSocket;
  DrivenSocket.all = [];
  g.WebSocket = DrivenSocket;
  cleanups.push(() => {
    g.WebSocket = real;
  });
  return () => {
    const s = DrivenSocket.all.filter((w) => w.url.endsWith('/ws/jobs'));
    assert.equal(s.length, 1, 'one /ws/jobs socket');
    return s[0];
  };
}

async function socketOpen(s: DrivenSocket) {
  await act(async () => s.onopen?.());
  await settle();
}

async function socketFrame(s: DrivenSocket, frame: object) {
  await act(async () => s.onmessage?.({ data: JSON.stringify(frame) }));
  await settle();
}

const BMC_MOCK = { backend: 'mock', hostNodeId: 'n1', config: { targets: [] } };

/** NODE ACCESS with a mock BMC whose configure job reads as `status()`. */
async function bmcTab(status: () => string | 'error') {
  return mountTab(
    '/settings/node-access',
    api(({ url, method }) => {
      if (url.endsWith('/api/bmc/config') && method === 'POST')
        return json(202, { id: 'bj1', kind: 'bmc.configure', status: 'running', spec: null, createdBy: 'x', createdAt: '' });
      if (url.endsWith('/api/bmc/config')) return json(200, BMC_MOCK);
      if (url.endsWith('/api/jobs/bj1')) {
        const s = status();
        return s === 'error' ? json(500) : json(200, { id: 'bj1', kind: 'bmc.configure', status: s, error: 'agent said: exit 3', spec: null, createdBy: 'x', createdAt: '' });
      }
      return undefined;
    }),
  );
}

async function applyBMC(r: { container: HTMLElement }) {
  await click(sectionButton(r.container, 'bmc', 'APPLY'));
  await click(confirmButton('APPLY'));
}

const jobReads = (calls: Call[]) => calls.filter((c) => c.url.endsWith('/api/jobs/bj1')).length;

describe('TC-1019-12 the BMC outcome comes from /ws/jobs events, not a timer', () => {
  test('a succeeded frame shows the applied note', async () => {
    const socket = driveSockets();
    let status = 'running';
    const { r, calls } = await bmcTab(() => status);
    await applyBMC(r);
    const s = socket();
    await socketOpen(s);
    assert.equal(jobReads(calls), 1, 'read once on open');
    assert.ok(sectionText(r.container, 'bmc').includes('APPLYING…'), 'still waiting while the job runs');
    status = 'succeeded';
    await socketFrame(s, { type: 'succeeded', jobId: 'bj1', ts: '' });
    assert.equal(jobReads(calls), 2, 'read again on the terminal event, never on a timer');
    assert.ok(sectionText(r.container, 'bmc').includes('Applied — BMC controls now follow the advertised targets.'));
    assert.equal(s.closed, true, 'the socket closed');
  });

  test('a failed frame shows the sentence and the Tasks link, not the raw job error', async () => {
    const socket = driveSockets();
    let status = 'running';
    const { r, calls } = await bmcTab(() => status);
    await applyBMC(r);
    const s = socket();
    await socketOpen(s);
    status = 'failed';
    await socketFrame(s, { type: 'failed', jobId: 'bj1', ts: '' });
    const text = sectionText(r.container, 'bmc');
    assert.ok(text.includes("The BMC change didn't apply."), text);
    const link = section(r.container, 'bmc').find((e) => e.tagName === 'A' && (e.textContent ?? '').includes('See its task in Tasks'));
    assert.equal(link?.getAttribute('href'), '/tasks?id=bj1');
    assert.ok(!text.includes('agent said'), 'the raw job error is shown');
    assert.equal(jobReads(calls), 2);
  });

  test('a failed read during the wait says so, with the Tasks link', async () => {
    const socket = driveSockets();
    const { r } = await bmcTab(() => 'error');
    await applyBMC(r);
    await socketOpen(socket());
    const text = sectionText(r.container, 'bmc');
    assert.ok(text.includes("Rasputin couldn't read how the BMC change ended."), text);
    const link = section(r.container, 'bmc').find((e) => e.tagName === 'A' && e.getAttribute('href') === '/tasks?id=bj1');
    assert.ok(link, 'the Tasks link');
  });

  test('unmounting mid-wait closes the socket and shows no error', async () => {
    const socket = driveSockets();
    const { r, calls } = await bmcTab(() => 'running');
    await applyBMC(r);
    const s = socket();
    await socketOpen(s);
    await cleanups.pop()?.(); // the render's unmount
    await settle();
    assert.equal(s.closed, true);
    assert.ok(!(document.body.textContent ?? '').includes('BMC change'), 'an error showed after unmount');
    assert.equal(jobReads(calls), 1);
  });
});

describe('TC-1019-13 the BMC address map is checked before anything is sent', () => {
  test('{not json shows the sentence and sends no POST', async () => {
    const { r, calls } = await mountTab(
      '/settings/node-access',
      api(({ url, method }) =>
        url.endsWith('/api/bmc/config') && method === 'GET'
          ? json(200, { backend: 'bitscope', hostNodeId: 'n1', config: { targets: [] } })
          : undefined,
      ),
    );
    const map = r.container.querySelector('textarea[aria-label="Address map JSON"]') as HTMLTextAreaElement;
    assert.ok(map);
    await type(map as unknown as HTMLInputElement, '{not json');
    await click(sectionButton(r.container, 'bmc', 'APPLY'));
    assert.ok(sectionShows(r.container, 'bmc', 'The address map is not valid JSON.'), sectionText(r.container, 'bmc'));
    assert.ok(!document.querySelector('[role="dialog"]'), 'the confirm opened');
    assert.equal(writes(calls, '/api/bmc/config').length, 0);
  });
});

// The load each section makes, and the sentence it shows when that load fails.
const LOADS: Array<{ tab: string; path: string; sections: Array<[string, string]> }> = [
  {
    tab: '/settings/cluster',
    path: '/api/setup/state',
    sections: [
      ['name', "Rasputin couldn't read the cluster name."],
      ['deployment-mode', "Rasputin couldn't read the deployment mode."],
    ],
  },
  { tab: '/settings/cluster', path: '/api/settings/dns-forwarding', sections: [['network-dns', "Rasputin couldn't read the network DNS settings."]] },
  { tab: '/settings/cluster', path: '/api/obs/status', sections: [['metrics-and-logs', "Rasputin couldn't read whether metrics & logs are on."]] },
  {
    tab: '/settings/node-access',
    path: '/api/console/root-password',
    sections: [['console-root-password', "Rasputin couldn't read the console root password's status."]],
  },
  { tab: '/settings/node-access', path: '/api/enroll/operator-key', sections: [['ssh-key', "Rasputin couldn't read the saved SSH key."]] },
  { tab: '/settings/node-access', path: '/api/bmc/config', sections: [['bmc', "Rasputin couldn't read the BMC settings."]] },
];

describe('TC-1019-14 every section shows its load failure as a sentence', () => {
  for (const { tab, path: failing, sections } of LOADS) {
    const names = sections.map(([id]) => id).join(', ');
    test(`${names}: a bodyless 500 shows the fallback and Loading… clears`, async () => {
      const { r, text } = await mountTab(tab, api(({ url }) => (url.endsWith(failing) ? json(500) : undefined)));
      for (const [id, sentence] of sections) {
        assert.ok(isSentence(sentence), sentence);
        assert.ok(sectionShows(r.container, id, sentence), `${id}: ${sectionText(r.container, id)}`);
        assert.ok(!sectionText(r.container, id).includes('Loading…'), `${id} is still loading`);
      }
      assertNoPlumbing(text());
    });

    test(`${names}: the api's own sentence shows word for word`, async () => {
      const { r, text } = await mountTab(
        tab,
        api(({ url }) => (url.endsWith(failing) ? json(503, { error: 'Some api sentence.' }) : undefined)),
      );
      for (const [id] of sections) {
        assert.ok(sectionShows(r.container, id, 'Some api sentence.'), `${id}: ${sectionText(r.container, id)}`);
        assert.ok(!sectionText(r.container, id).includes('Loading…'));
      }
      assertNoPlumbing(text());
    });
  }
});

const KEY = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIB3Nzb1cMPHdiE8U7Vp0mRfAe6kFxvYPZPRkzVxXqLZ9 me@laptop';

// Each write, the api state it starts from, how the user makes it, and the sentence a bodyless 500 shows.
const WRITES: Array<{
  name: string;
  tab: string;
  path: string;
  id: string;
  sentence: string;
  given?: Route;
  act: (root: HTMLElement) => Promise<void>;
}> = [
  {
    name: 'DNS save',
    tab: '/settings/cluster',
    path: '/api/settings/dns-forwarding',
    id: 'network-dns',
    sentence: "The network DNS settings weren't saved.",
    act: (root) => click(sectionToggle(root, 'network-dns')),
  },
  {
    name: 'metrics on',
    tab: '/settings/cluster',
    path: '/api/obs/enable',
    id: 'metrics-and-logs',
    sentence: "Metrics & logs weren't turned on.",
    act: async (root) => {
      await click(sectionToggle(root, 'metrics-and-logs'));
      await click(confirmButton('TURN ON'));
    },
  },
  {
    name: 'metrics off',
    tab: '/settings/cluster',
    path: '/api/obs/disable',
    id: 'metrics-and-logs',
    sentence: "Metrics & logs weren't turned off.",
    given: ({ url }) => (url.endsWith('/api/obs/status') ? json(200, { enabled: true, state: 'on', healthy: true }) : undefined),
    act: async (root) => {
      await click(sectionToggle(root, 'metrics-and-logs'));
      await click(confirmButton('TURN OFF'));
    },
  },
  {
    name: 'mode switch',
    tab: '/settings/cluster',
    path: '/api/setup/mode',
    id: 'deployment-mode',
    sentence: "The deployment mode wasn't changed.",
    act: (root) => switchMode({ container: root }, 'Join my existing network'),
  },
  {
    name: 'name save',
    tab: '/settings/cluster',
    path: '/api/setup/install-name',
    id: 'name',
    sentence: "The cluster name wasn't saved.",
    act: async (root) => {
      await type(nameInput(root), 'new-name');
      await click(sectionButton(root, 'name', 'SAVE'));
    },
  },
  {
    name: 'SSH key save',
    tab: '/settings/node-access',
    path: '/api/enroll/operator-key',
    id: 'ssh-key',
    sentence: "The SSH key wasn't saved.",
    act: async (root) => {
      await type(root.querySelector('input[aria-label="SSH public key"]') as HTMLInputElement, KEY);
      await click(sectionButton(root, 'ssh-key', 'SAVE KEY'));
    },
  },
  {
    name: 'SSH key clear',
    tab: '/settings/node-access',
    path: '/api/enroll/operator-key',
    id: 'ssh-key',
    sentence: "The SSH key wasn't cleared.",
    given: ({ url, method }) =>
      url.endsWith('/api/enroll/operator-key') && method === 'GET' ? json(200, { key: KEY, captured: true, ignoredKeys: 0 }) : undefined,
    act: async (root) => {
      await click(sectionButton(root, 'ssh-key', 'CLEAR'));
      await click(confirmButton('CLEAR KEY'));
    },
  },
  {
    name: 'console root password set',
    tab: '/settings/node-access',
    path: '/api/console/root-password',
    id: 'console-root-password',
    sentence: "The console root password wasn't saved.",
    act: async (root) => {
      await type(root.querySelector('input[aria-label="Console root password"]') as HTMLInputElement, 'correct horse battery');
      await type(root.querySelector('input[aria-label="Confirm the console root password"]') as HTMLInputElement, 'correct horse battery');
      await click(sectionButton(root, 'console-root-password', 'SET ON ALL NODES'));
    },
  },
  {
    name: 'console root password push',
    tab: '/settings/node-access',
    path: '/api/console/root-password/push',
    id: 'console-root-password',
    sentence: "The console root password wasn't applied to the nodes again.",
    given: ({ url, method }) =>
      url.endsWith('/api/console/root-password') && method === 'GET' ? json(200, { set: true, hashId: 'h', nodes: [] }) : undefined,
    act: (root) => click(sectionButton(root, 'console-root-password', 'RE-APPLY TO ALL NODES')),
  },
  {
    name: 'BMC apply',
    tab: '/settings/node-access',
    path: '/api/bmc/config',
    id: 'bmc',
    sentence: "The BMC change wasn't applied.",
    given: ({ url, method }) => (url.endsWith('/api/bmc/config') && method === 'GET' ? json(200, BMC_MOCK) : undefined),
    act: (root) => applyBMC({ container: root }),
  },
  {
    name: 'BMC detect',
    tab: '/settings/node-access',
    path: '/api/bmc/probe',
    id: 'bmc',
    sentence: "Rasputin couldn't detect the board.",
    given: ({ url, method }) =>
      url.endsWith('/api/bmc/config') && method === 'GET'
        ? json(200, { backend: 'turingpi', hostNodeId: 'n1', config: { endpoint: '', user: 'root' } })
        : undefined,
    act: (root) => click(sectionButton(root, 'bmc', 'DETECT BOARD')),
  },
];

describe('TC-1019-15 every write failure shows its own sentence', () => {
  for (const w of WRITES) {
    test(`${w.name}: a bodyless 500 shows "${w.sentence}"`, async () => {
      const { r, calls, text } = await mountTab(
        w.tab,
        api((c) => (c.method !== 'GET' && c.url.endsWith(w.path) ? json(500) : w.given?.(c))),
      );
      await w.act(r.container);
      assert.equal(writes(calls, w.path).length, 1, `${w.name} sent its write`);
      assert.ok(isSentence(w.sentence));
      assert.ok(sectionShows(r.container, w.id, w.sentence), `${w.id}: ${sectionText(r.container, w.id)}`);
      assertNoPlumbing(text());
    });
  }
});

const NODE = NODES[0] as unknown as Node;

describe('TC-1019-16 the copy', () => {
  test('SSH KEY FOR NEW NODES never says operator', async () => {
    const { r } = await mountTab(
      '/settings/node-access',
      api(({ url, method }) =>
        url.endsWith('/api/enroll/operator-key') && method === 'GET' ? json(200, { key: KEY, captured: true, ignoredKeys: 0 }) : undefined,
      ),
    );
    assert.equal((r.container.querySelector('#ssh-key')?.textContent ?? '').trim(), 'SSH KEY FOR NEW NODES');
    const text = sectionText(r.container, 'ssh-key');
    assert.ok(!/operator/i.test(text), text);
    assert.ok(text.includes('replacing the SSH key on an enrolled node'));
    const replace = r.container.querySelector('input[aria-label="Replacement SSH public key"]');
    assert.ok(replace, 'the replacement field is labelled without "operator"');
    await click(sectionButton(r.container, 'ssh-key', 'CLEAR'));
    const dialog = document.querySelector('[role="dialog"]');
    assert.equal(dialog?.getAttribute('aria-label'), 'Clear the SSH key for new nodes?');
  });

  test('with no key saved, the field is labelled without "operator"', async () => {
    const { r } = await mountTab('/settings/node-access');
    assert.ok(r.container.querySelector('input[aria-label="SSH public key"]'));
    for (const el of section(r.container, 'ssh-key')) {
      for (const a of ['aria-label', 'title', 'placeholder']) assert.ok(!/operator/i.test(el.getAttribute(a) ?? ''));
    }
  });

  test('APPEARANCE, on /profile, says Rasputin, and that sign-in pages always use Mission Control', async () => {
    const ws = stubWebSocket();
    cleanups.push(ws.restore);
    const { r } = await mountAt(
      '/profile',
      profileRoute(),
      <MeContext.Provider value={ME_PROFILE}>
        <ProfilePage />
      </MeContext.Provider>,
    );
    const text = r.container.querySelector('#appearance')?.closest('section')?.textContent ?? '';
    assert.ok(text.includes('Choose how Rasputin looks.'), text);
    assert.ok(text.includes('Sign-in pages always use Mission Control.'), text);
    assert.ok(!text.includes('the control plane'));
  });

  test('NETWORK DNS names <app>.lan.<your-cluster>.internal', async () => {
    const { r } = await mountTab('/settings/cluster');
    const text = sectionText(r.container, 'network-dns');
    assert.ok(text.includes('<app>.lan.<your-cluster>.internal'), text);
    assert.ok(!text.includes('jellyfin.<your-cluster>.internal'));
  });

  test('the metrics-off messages point at Settings → Cluster', async () => {
    for (const [name, ui] of [
      ['Containers', <ContainersTab key="c" node={NODE} obsEnabled={false} />],
      ['Logs', <LogsTab key="l" node={NODE} range="1h" obsEnabled={false} />],
      ['IDS alerts', <IDSAlertsTab key="i" node={NODE} range="1h" obsEnabled={false} />],
      ['node drawer', <NodeDetailDrawer key="d" node={NODE} open onClose={() => {}} range="1h" obsEnabled={false} />],
    ] as const) {
      const { r } = await mountAt('/metrics', api(), ui);
      const text = document.body.textContent ?? '';
      assert.ok(text.includes('Settings → Cluster'), `${name}: ${text}`);
      await cleanups.pop()?.();
      void r;
    }
  });

  test("the Add-node wizard's saved-key hint points at Settings → Node access", async () => {
    await mountAt(
      '/',
      api(({ url }) => (url.endsWith('/api/enroll/operator-key') ? json(200, { key: KEY, captured: true, ignoredKeys: 0 }) : undefined)),
      <AddNodeWizard clusterPrefix="c" clusterHostname="" taken={new Set()} onClose={() => {}} onMinted={() => {}} />,
    );
    const text = document.body.textContent ?? '';
    assert.ok(text.includes('change the saved key under Settings → Node access'), text);
  });
});

describe('TC-1019-17 the new sources carry no engine name or authenticator brand', () => {
  const NEW = [
    ...sources('components/settings'),
    'components/InstallNameForm.tsx',
    'lib/job-outcome.ts',
    'lib/setup-state-context.ts',
    'app/(authed)/settings/layout.tsx',
    'app/(authed)/settings/page.tsx',
    'app/(authed)/settings/cluster/page.tsx',
    'app/(authed)/settings/node-access/page.tsx',
  ];

  test('the source scan finds nothing in them, and no exemption names them', () => {
    assert.ok(NEW.length >= 13, NEW.join(', '));
    for (const file of NEW) {
      const hits = scanSource(forbiddenList, file, readFileSync(path.join(UI_ROOT, file), 'utf8'));
      assert.deepEqual(hits, [], file);
    }
    for (const ex of forbiddenList.exemptions) assert.ok(!NEW.includes(ex.file), `${ex.file} is exempted`);
  });
});
