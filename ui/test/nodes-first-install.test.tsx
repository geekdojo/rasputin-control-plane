// The DOM must exist before react-dom loads: keep this import first.
import { button, click, json, render, settle, stubFetch, type Call, type Route } from './dom';
import { win } from './dom-globals';
import assert from 'node:assert/strict';
import { afterEach, describe, test } from 'node:test';
import { act } from 'react';
// Non-public Next path, as in test/shells.test.tsx: Next publishes no way to
// give a test its router.
import { AppRouterContext, type AppRouterInstance } from 'next/dist/shared/lib/app-router-context.shared-runtime';
import NodesPage from '../app/(authed)/page';
import type { CurrentUser } from '../lib/auth';
import { MeContext } from '../lib/me-context';
import { assertAbsent } from './dom-assert';
import { ME_ADMIN, ME_NONE, ME_OPERATOR, ME_VIEWER, opsNamed } from './me-fixtures';

// The first-install report prompt on the real Nodes page
// (geekdojo/geekdojo-brain#1209), TC-1209-27 to TC-1209-30.

const cleanups: Array<() => Promise<void> | void> = [];
afterEach(async () => {
  while (cleanups.length) await cleanups.pop()?.();
});

const REPORT_PATH = '/api/setup/install-report';
const NODE = {
  id: 'cp1',
  role: 'controlplane',
  hostname: 'cp1',
  agentVersion: 'v1',
  firstSeen: '2026-12-21T00:00:00Z',
  lastSeen: '2026-12-21T00:00:00Z',
  status: 'online',
};

const pathOf = (c: Call) => new URL(c.url, 'http://localhost').pathname;

function state(installReportPending?: boolean) {
  return {
    steps: [],
    completed: true,
    installName: 'home',
    hasUsers: true,
    trustConfigured: true,
    mode: 'lan_peer',
    firewallCapable: false,
    consoleRootSet: false,
    clusterHostname: 'home1.local',
    clusterId: 'home1',
    ...(installReportPending === undefined ? {} : { installReportPending }),
  };
}

type StateAnswer = { pending?: boolean } | { status: number } | 'reject';

const noop = () => {};
const router = { back: noop, forward: noop, refresh: noop, push: noop, prefetch: noop, replace: noop } as unknown as AppRouterInstance;

/** Renders the real Nodes page as me, with /api/setup/state answered by answer. */
async function mountNodes(me: CurrentUser, answer: StateAnswer, route: Route = () => undefined) {
  const api = stubFetch((call) => {
    const p = pathOf(call);
    if (p === '/api/setup/state') {
      if (answer === 'reject') throw new TypeError('Failed to fetch');
      if ('status' in answer) return json(answer.status, { error: 'x' });
      return json(200, state(answer.pending));
    }
    if (p === '/api/nodes') return json(200, [NODE]);
    if (p === REPORT_PATH) return route(call) ?? json(200, state(false));
    return route(call);
  });
  cleanups.push(api.restore);
  const r = await render(
    <AppRouterContext.Provider value={router}>
      <MeContext.Provider value={me}>
        <NodesPage />
      </MeContext.Provider>
    </AppRouterContext.Provider>,
  );
  cleanups.push(r.unmount);
  await settle();
  const posts = () => api.calls.filter((c) => pathOf(c) === REPORT_PATH);
  return { r, api, posts };
}

const dialog = () => document.querySelector('[data-first-install]');

/** The bubble-phase click recorder (F-1209-10): records each link activation, then prevents navigation. */
function watchLinks(): string[] {
  const hrefs: string[] = [];
  const onClick = (e: Event) => {
    const a = (e.target as Element | null)?.closest?.('a') ?? null;
    if (a && !e.defaultPrevented) hrefs.push(a.getAttribute('href') ?? '');
    e.preventDefault();
  };
  document.addEventListener('click', onClick);
  cleanups.push(() => document.removeEventListener('click', onClick));
  return hrefs;
}

/** Replaces navigator.sendBeacon with a recorder. */
function watchBeacons(): string[] {
  const urls: string[] = [];
  const nav = globalThis.navigator as unknown as Record<string, unknown>;
  const had = Object.getOwnPropertyDescriptor(nav, 'sendBeacon');
  Object.defineProperty(nav, 'sendBeacon', {
    configurable: true,
    writable: true,
    value: (url: string) => {
      urls.push(String(url));
      return true;
    },
  });
  cleanups.push(() => {
    if (had) Object.defineProperty(nav, 'sendBeacon', had);
    else delete nav.sendBeacon;
  });
  return urls;
}

async function choose(value: string): Promise<void> {
  const select = dialog()?.querySelector('select');
  assert.ok(select, 'no select');
  await act(async () => {
    const setter = Object.getOwnPropertyDescriptor(Object.getPrototypeOf(select), 'value')?.set;
    setter?.call(select, value);
    select.dispatchEvent(new win.Event('change', { bubbles: true }) as unknown as Event);
  });
}

function reportLink(): HTMLAnchorElement {
  const a = dialog()?.querySelector('a');
  assert.ok(a, 'no Report link');
  return a as HTMLAnchorElement;
}

describe('TC-1209-27 no outbound request from the dialog flow (F-1209-01)', () => {
  for (const way of ['report', 'skip'] as const) {
    test(`${way}: every fetch is same-origin, the only new path is the decision, and no beacon`, async () => {
      const links = watchLinks();
      const beacons = watchBeacons();
      const { api } = await mountNodes(ME_ADMIN, { pending: true });
      assert.ok(dialog(), 'no dialog');
      const before = new Set(api.calls.map(pathOf));
      if (way === 'report') {
        await choose('youtube');
        await click(reportLink());
      } else {
        await click(button(dialog() as Element, 'Skip'));
      }
      for (const c of api.calls) {
        assert.equal(new URL(c.url, 'http://localhost').origin, 'http://localhost', `cross-origin fetch ${c.url}`);
        assert.ok(new URL(c.url, 'http://localhost').host !== 'rasputin.geekdojo.com', `fetch to the site: ${c.url}`);
      }
      const added = [...new Set(api.calls.map(pathOf))].filter((p) => !before.has(p));
      assert.deepEqual(added, [REPORT_PATH]);
      assert.deepEqual(beacons, [], 'a beacon was sent');
      assert.deepEqual(links, way === 'report' ? ['https://rasputin.geekdojo.com/installed/youtube/'] : []);
    });
  }
});

describe('TC-1209-28 who sees the dialog on Nodes', () => {
  test('pending, with setup.install_report: the dialog shows', async () => {
    await mountNodes(ME_ADMIN, { pending: true });
    assert.ok(dialog() !== null, 'no dialog for an administrator');
  });
  for (const [name, me, answer] of [
    ['pending, viewer', ME_VIEWER, { pending: true }],
    ['pending, operator', ME_OPERATOR, { pending: true }],
    ['not pending', ME_ADMIN, { pending: false }],
    ['field missing', ME_ADMIN, {}],
  ] as const) {
    test(`${name}: no dialog`, async () => {
      const { posts } = await mountNodes(me, answer);
      assertAbsent(dialog(), `a dialog for ${name}`);
      assert.equal(posts().length, 0, 'a decision was posted');
    });
  }
  test('not pending: opening and closing Add node brings up no dialog and posts nothing', async () => {
    const { r, posts } = await mountNodes(ME_ADMIN, { pending: false });
    const add = r.container.querySelector('polygon[stroke-dasharray="3 4"]')?.parentElement;
    assert.ok(add, 'no add-node bay');
    await act(async () => {
      add.dispatchEvent(new win.MouseEvent('click', { bubbles: true }) as unknown as Event);
    });
    await settle();
    const wizard = document.querySelector('[role="dialog"][aria-label="Add node"]');
    assert.ok(wizard, 'the Add-node wizard did not open');
    await click(button(wizard, 'Close'));
    assertAbsent(document.querySelector('[role="dialog"][aria-label="Add node"]'), 'the wizard stayed open');
    assertAbsent(dialog(), 'the report dialog appeared');
    assert.equal(posts().length, 0, 'a decision was posted');
  });
});

// TC-1285-23 (the offer half): the install-report offer reads
// setup.install_report alone.
describe('TC-1285-23 the install-report offer needs setup.install_report', () => {
  for (const [name, me, want] of [
    ['admin', ME_ADMIN, true],
    ['operator', ME_OPERATOR, false],
    ['viewer', ME_VIEWER, false],
    ['no role', ME_NONE, false],
    ['only setup.install_report', { ...ME_NONE, operations: opsNamed('setup.install_report') }, true],
    ['only setup.complete', { ...ME_NONE, operations: opsNamed('setup.complete') }, false],
  ] as const) {
    test(`${name}: ${want ? 'the offer' : 'no offer'}`, async () => {
      await mountNodes(me, { pending: true });
      assert.equal(dialog() !== null, want);
    });
  }
});

describe('TC-1209-29 Nodes stays usable when the read fails', () => {
  for (const [name, answer] of [
    ['a 500', { status: 500 }],
    ['offline', 'reject'],
  ] as const) {
    test(`${name}: no dialog, and the grid shows the node`, async () => {
      const { r } = await mountNodes(ME_ADMIN, answer);
      assertAbsent(dialog(), 'a dialog');
      assert.ok((r.container.textContent ?? '').includes('cp1'), 'the grid does not show the node');
    });
  }
});

describe('TC-1209-30 Nodes posts the right body', () => {
  test('Skip posts {"choice":"skip"} and the dialog goes away', async () => {
    const { posts } = await mountNodes(ME_ADMIN, { pending: true });
    await click(button(dialog() as Element, 'Skip'));
    assert.deepEqual(
      posts().map((c) => c.body),
      ['{"choice":"skip"}'],
    );
    assertAbsent(dialog(), 'the dialog stayed after Skip');
  });
  test('reddit-forum plus Report posts the report body', async () => {
    watchLinks();
    const { posts } = await mountNodes(ME_ADMIN, { pending: true });
    await choose('reddit-forum');
    await click(reportLink());
    assert.deepEqual(
      posts().map((c) => c.body),
      ['{"choice":"report","source":"reddit-forum"}'],
    );
  });
});
