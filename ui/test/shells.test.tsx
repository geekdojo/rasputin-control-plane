// The DOM must exist before react-dom loads: keep this import first.
import { button, click, json, render, settle, stubFetch, stubWebSocket, type Call, type Route } from './dom';
import assert from 'node:assert/strict';
import { afterEach, describe, mock, test } from 'node:test';
import type { ReactNode } from 'react';
// Non-public Next paths, as in test/authed-layout.test.tsx (F-1005-32): Next
// publishes no way to give a test its router or pathname; if an upgrade moves
// these modules, the test build fails until the imports are updated.
import { AppRouterContext, type AppRouterInstance } from 'next/dist/shared/lib/app-router-context.shared-runtime';
import { PathnameContext, SearchParamsContext } from 'next/dist/shared/lib/hooks-client-context.shared-runtime';
import AuthedLayout from '../app/(authed)/layout';
import OverviewPage from '../app/(authed)/page';
import AppsPage from '../app/(authed)/apps/page';
import SettingsClusterPage from '../app/(authed)/settings/cluster/page';
import SetupPage from '../app/(authed)/setup/page';
import LoginPage from '../app/login/page';
import { listBusTokens } from '../lib/api';
import { useMe } from '../lib/me-context';
import { NO_ACCESS_SENTENCE } from '../components/shell/NoAccess';
import { ME_ADMIN, ME_NONE, ME_OPERATOR, ME_VIEWER } from './me-fixtures';

// The three shells and the signed-in layout that picks them
// (geekdojo/geekdojo-brain#1022): every case renders the real layout over a
// recording fetch stub and a recording WebSocket stub.

const cleanups: Array<() => Promise<void> | void> = [];
afterEach(async () => {
  while (cleanups.length) await cleanups.pop()?.();
});

const BANNER = "First-run setup isn't complete.";
const STATS = ['NODES ON LAN', 'ON MESH', 'ALERTS', 'TASKS RUNNING'];
const CLUSTER_CALLS = ['/api/nodes', '/api/jobs', '/api/alerts', '/api/setup/state'];

function fakeRouter(): { router: AppRouterInstance; replaced: string[] } {
  const replaced: string[] = [];
  const noop = () => {};
  const router = {
    back: noop,
    forward: noop,
    refresh: noop,
    push: noop,
    prefetch: noop,
    replace: (to: string) => {
      replaced.push(to);
    },
  } as unknown as AppRouterInstance;
  return { router, replaced };
}

/** The request path of a recorded call. */
const pathOf = (c: Call) => new URL(c.url, 'http://localhost').pathname;

/** The side nav: the one <nav> without a label (PageTabs' strips carry one). */
const sideNav = (root: ParentNode) => root.querySelector('nav:not([aria-label])');

/** The me the stub answers: a body, a status, or a network failure. */
type MeAnswer = { body: unknown } | { status: number } | 'reject';

/**
 * Renders the real signed-in layout at path around children, with me
 * answered by meAnswer() at each read and every other call by route.
 */
async function renderLayout(path: string, me: () => MeAnswer, children: ReactNode, route: Route = () => undefined) {
  window.history.replaceState(null, '', path);
  cleanups.push(() => window.history.replaceState(null, '', '/'));
  const ws = stubWebSocket();
  cleanups.push(ws.restore);
  const api = stubFetch((call) => {
    if (pathOf(call) === '/api/auth/me') {
      const a = me();
      if (a === 'reject') throw new TypeError('Failed to fetch');
      return 'body' in a ? json(200, a.body) : json(a.status, { error: 'x' });
    }
    return route(call);
  });
  cleanups.push(api.restore);
  const { router, replaced } = fakeRouter();
  const r = await render(
    <AppRouterContext.Provider value={router}>
      <PathnameContext.Provider value={path}>
        <SearchParamsContext.Provider value={new URLSearchParams()}>
          <AuthedLayout>{children}</AuthedLayout>
        </SearchParamsContext.Provider>
      </PathnameContext.Provider>
    </AppRouterContext.Provider>,
  );
  cleanups.push(r.unmount);
  const text = () => r.container.textContent ?? '';
  const meReads = () => api.calls.filter((c) => pathOf(c) === '/api/auth/me').length;
  return { r, api, ws, replaced, text, meReads };
}

/** A page child whose presence in the DOM shows the page was mounted. */
function Sentinel({ name, children }: { name: string; children?: ReactNode }) {
  return (
    <>
      <p>{`SENTINEL ${name}`}</p>
      {children}
    </>
  );
}

describe('TC-1022-01 the account shell makes no cluster call', () => {
  for (const [path, Page] of [
    ['/', OverviewPage],
    ['/apps', AppsPage],
    ['/settings/cluster', SettingsClusterPage],
    ['/setup', SetupPage],
  ] as const) {
    test(`a role-less account on ${path}`, async () => {
      const { r, api, ws, text } = await renderLayout(path, () => ({ body: ME_NONE }), (
        <Sentinel name={path}>
          <Page />
        </Sentinel>
      ));
      assert.ok(text().includes('An administrator needs to give you access.'), 'the NoAccess sentence');
      assert.ok(r.container.querySelector('a[href="/settings"]'), 'a link to Profile');
      assert.equal(sideNav(r.container), null, 'a side nav rendered');
      for (const s of STATS) assert.ok(!text().includes(s), `the ${s} stat rendered`);
      assert.ok(!text().includes(BANNER), 'the first-run banner rendered');
      assert.ok(!text().includes(`SENTINEL ${path}`), 'the page was mounted');

      const paths = api.calls.map(pathOf);
      assert.ok(paths.length > 0);
      for (const p of paths) assert.ok(p === '/api/auth/me' || p.startsWith('/api/me'), `a call to ${p}`);
      const sockets = ws.sockets.map((s) => new URL(s.url).pathname);
      assert.deepEqual(sockets, ['/ws/me']);
    });
  }
});

describe('TC-1022-07 a /ws/me frame that drops view swaps the console shell for the account shell', () => {
  test('a viewer on / becomes role-less', async () => {
    let me: unknown = ME_VIEWER;
    const { r, api, ws, text } = await renderLayout('/', () => ({ body: me }), <Sentinel name="overview" />);
    const [jobs] = ws.on('/ws/jobs');
    const [inventory] = ws.on('/ws/inventory');
    assert.ok(jobs && inventory, 'the console shell opened /ws/jobs and /ws/inventory');
    assert.ok(sideNav(r.container), 'the console shell has its side nav');

    me = ME_NONE;
    const before = api.calls.length;
    await ws.on('/ws/me')[0].message({ type: 'me.changed' });

    assert.ok(text().includes(NO_ACCESS_SENTENCE), 'NoAccess on /');
    assert.equal(sideNav(r.container), null, 'the side nav is gone');
    assert.ok(jobs.closeCalls > 0, '/ws/jobs was closed');
    assert.ok(inventory.closeCalls > 0, '/ws/inventory was closed');
    const after = api.calls.slice(before).map(pathOf);
    for (const p of ['/api/nodes', '/api/jobs', '/api/alerts']) assert.ok(!after.includes(p), `${p} after the swap`);
  });
});

describe('TC-1022-09 an unchanged re-read re-renders nothing', () => {
  test('an admin on / keeps the console shell for an equal me', async () => {
    let renders = 0;
    function MeReader() {
      renders++;
      return <p>{useMe()?.name}</p>;
    }
    const { ws, meReads } = await renderLayout('/', () => ({ body: { ...ME_ADMIN, capabilities: [...ME_ADMIN.capabilities] } }), (
      <MeReader />
    ));
    const reads = meReads();
    const rendered = renders;
    await ws.on('/ws/me')[0].message({ type: 'me.changed' });
    assert.equal(meReads(), reads + 1, 'the frame re-read me');
    assert.equal(renders, rendered, 'an equal me was handed down again');
    const jobs = ws.on('/ws/jobs');
    assert.equal(jobs.length, 1, '/ws/jobs was constructed again');
    assert.equal(jobs[0].closeCalls, 0, '/ws/jobs was closed');
  });
});

/** A page whose button makes a call the api refuses with 403. */
function RefusedCall() {
  return (
    <button type="button" onClick={() => listBusTokens().catch(() => {})}>
      TRY
    </button>
  );
}

describe('TC-1022-10 a failed re-read goes to /login and keeps nothing', () => {
  const failures: Array<[string, MeAnswer]> = [
    ['401', { status: 401 }],
    ['500', { status: 500 }],
    ['a network failure', 'reject'],
  ];
  for (const trigger of ['a 403', 'a /ws/me frame'] as const) {
    for (const [name, failure] of failures) {
      test(`${trigger}, then a re-read answering ${name}`, async () => {
        let answer: MeAnswer = { body: ME_ADMIN };
        const { r, ws, replaced, text } = await renderLayout(
          '/',
          () => answer,
          <RefusedCall />,
          (c) => (pathOf(c) === '/api/bus/tokens' ? json(403, { error: "You can't do that." }) : undefined),
        );
        assert.ok(sideNav(r.container), 'the console shell rendered');
        answer = failure;
        if (trigger === 'a 403') await click(button(r.container, 'TRY'));
        else await ws.on('/ws/me')[0].message({ type: 'me.changed' });
        assert.deepEqual(replaced, ['/login']);
        assert.equal(sideNav(r.container), null, 'the old shell stayed up');
        assert.ok(text().includes('LOADING…'));
      });
    }
  }
});

describe('TC-1022-11 no shell when the first me fails', () => {
  for (const [name, failure] of [
    ['401', { status: 401 }],
    ['500', { status: 500 }],
    ['a network failure', 'reject'],
  ] as const) {
    test(`the first me answering ${name}`, async () => {
      const { r, api, ws, replaced, text } = await renderLayout('/', () => failure as MeAnswer, <Sentinel name="overview" />);
      assert.ok(text().includes('LOADING…'));
      assert.deepEqual(replaced, ['/login']);
      assert.equal(sideNav(r.container), null, 'a side nav rendered');
      assert.ok(!text().includes(NO_ACCESS_SENTENCE), 'NoAccess rendered');
      assert.deepEqual(ws.sockets, [], 'a socket was opened');
      const paths = api.calls.map(pathOf);
      for (const p of CLUSTER_CALLS) assert.ok(!paths.includes(p), `a call to ${p}`);
    });
  }
});

describe('TC-1022-12 a reconnect catches up a missed frame', () => {
  test('a role-less person on /settings gets view while /ws/me was down', async () => {
    let me: unknown = ME_NONE;
    const { r, ws, meReads } = await renderLayout('/settings', () => ({ body: me }), <Sentinel name="profile" />);
    const [first] = ws.on('/ws/me');
    let reads = meReads();
    await first.open();
    assert.equal(meReads(), reads + 1, 'the first onopen re-read me once');
    assert.equal(sideNav(r.container), null);

    // The connection drops; the frame sent meanwhile is never delivered.
    me = { ...ME_VIEWER, sub: ME_NONE.sub, name: ME_NONE.name };
    mock.timers.enable({ apis: ['setTimeout'] });
    try {
      first.drop();
      mock.timers.tick(30_000);
    } finally {
      mock.timers.reset();
    }
    const again = ws.on('/ws/me');
    assert.equal(again.length, 2, '/ws/me reconnected');
    reads = meReads();
    await again[1].open();
    assert.equal(meReads(), reads + 1, 'the reconnect onopen re-read me once');
    assert.ok(sideNav(r.container), 'the console shell rendered');
  });
});

describe('TC-1022-13 the top bar', () => {
  const cases: Array<[string, unknown, string | null]> = [
    ['admin', ME_ADMIN, 'ADMIN'],
    ['operator', ME_OPERATOR, 'OPERATOR'],
    ['viewer', ME_VIEWER, 'VIEWER'],
    ['no role', ME_NONE, null],
    ['root', { ...ME_NONE, role: 'root' }, null],
  ];
  for (const [name, me, badge] of cases) {
    test(name, async () => {
      const { r, api, replaced } = await renderLayout('/settings', () => ({ body: me }), <Sentinel name="profile" />, (c) =>
        pathOf(c) === '/api/auth/logout' ? json(200, { status: 'ok' }) : undefined,
      );
      const header = r.container.querySelector('header');
      assert.ok(header);
      const who = (me as { name: string }).name;
      const link = Array.from(header.querySelectorAll('a')).find((a) => a.textContent === who);
      assert.equal(link?.getAttribute('href'), '/settings', 'the name links to Profile');
      const bar = header.textContent ?? '';
      for (const b of ['ADMIN', 'OPERATOR', 'VIEWER']) assert.equal(bar.includes(b), b === badge, `badge ${b}`);
      if (name === 'no role' || name === 'root') {
        assert.ok(bar.includes('RASPUTIN'), 'the account bar shows RASPUTIN');
        for (const s of ['CLUSTER', ...STATS]) assert.ok(!bar.includes(s), `the ${s} stat in the account bar`);
      }

      await click(button(header, 'SIGN OUT'));
      assert.ok(api.calls.some((c) => c.method === 'POST' && pathOf(c) === '/api/auth/logout'), 'the logout post');
      assert.deepEqual(replaced, ['/login']);
    });
  }
});

describe('TC-1022-15 the first-run banner needs system', () => {
  test('only the admin on / sees it', async () => {
    const shown: string[] = [];
    for (const [name, me, path] of [
      ['admin on /', ME_ADMIN, '/'],
      ['operator on /', ME_OPERATOR, '/'],
      ['viewer on /', ME_VIEWER, '/'],
      ['admin on /setup', ME_ADMIN, '/setup'],
    ] as const) {
      const { text } = await renderLayout(path, () => ({ body: me }), <Sentinel name={name} />, (c) =>
        pathOf(c) === '/api/setup/state' ? json(200, { completed: false, mode: 'router', installName: 'Mu' }) : undefined,
      );
      if (text().includes(BANNER) && text().includes('FINISH SETUP')) shown.push(name);
    }
    assert.deepEqual(shown, ['admin on /']);
  });
});

describe('TC-1022-16 landing after sign-in', () => {
  for (const [name, user, setup, want] of [
    ['role-less', ME_NONE, { completed: true }, '/settings'],
    ['admin, setup completed', ME_ADMIN, { completed: true }, '/'],
    ['admin, setup incomplete', ME_ADMIN, { completed: false }, '/setup'],
  ] as const) {
    test(name, async () => {
      const api = stubFetch((c) => {
        if (pathOf(c) === '/api/auth/status') return json(200, { firstRun: false, ready: true, user });
        if (pathOf(c) === '/api/setup/state') return json(200, setup);
        return undefined;
      });
      cleanups.push(api.restore);
      const { router, replaced } = fakeRouter();
      const r = await render(
        <AppRouterContext.Provider value={router}>
          <LoginPage />
        </AppRouterContext.Provider>,
      );
      cleanups.push(r.unmount);
      await settle();
      assert.deepEqual(replaced, [want]);
      if (user === ME_NONE) {
        assert.ok(!api.calls.some((c) => pathOf(c) === '/api/setup/state'), 'a role-less landing read the setup state');
      }
    });
  }
});
