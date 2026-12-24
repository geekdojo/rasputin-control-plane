// The DOM must exist before react-dom loads: keep this import first.
import { button, click, json, render, settle, stubFetch, stubWebSocket, type Call, type Route, type StubSocket } from './dom';
import assert from 'node:assert/strict';
import { afterEach, describe, mock, test } from 'node:test';
import { act, useEffect, useState, type ReactNode } from 'react';
// Non-public Next paths, as in test/authed-layout.test.tsx (F-1005-32): Next
// publishes no way to give a test its router or pathname; if an upgrade moves
// these modules, the test build fails until the imports are updated.
import { AppRouterContext, type AppRouterInstance } from 'next/dist/shared/lib/app-router-context.shared-runtime';
import { PathnameContext, SearchParamsContext } from 'next/dist/shared/lib/hooks-client-context.shared-runtime';
import AuthedLayout from '../app/(authed)/layout';
import OverviewPage from '../app/(authed)/page';
import AppsPage from '../app/(authed)/apps/page';
import SettingsLayout from '../app/(authed)/settings/layout';
import ProfilePage from '../app/(authed)/profile/page';
import SettingsClusterPage from '../app/(authed)/settings/cluster/page';
import SetupPage from '../app/(authed)/setup/page';
import LoginPage from '../app/login/page';
import { errorSentence, listBusTokens } from '../lib/api';
import type { CurrentUser } from '../lib/auth';
import { MeContext } from '../lib/me-context';
import { SETTINGS_TABS } from '../components/settings/routes';
import { useMe } from '../lib/me-context';
import { NO_ACCESS_SENTENCE } from '../components/shell/NoAccess';
import { ADMIN_OPS, ME_ADMIN, ME_NONE, ME_OPERATOR, ME_VIEWER, NONE_OPS, OPERATOR_OPS, VIEWER_OPS, opsNamed, opsWithout } from './me-fixtures';
import { profileRoute } from './profile-fixtures';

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
const WAITING = '/api/accounts/waiting';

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
      assert.ok(r.container.querySelector('a[href="/profile"]'), 'a link to Profile');
      assert.equal(sideNav(r.container), null, 'a side nav rendered');
      for (const s of STATS) assert.ok(!text().includes(s), `the ${s} stat rendered`);
      assert.ok(!text().includes(BANNER), 'the first-run banner rendered');
      assert.ok(!text().includes(`SENTINEL ${path}`), 'the page was mounted');

      const paths = api.calls.map(pathOf);
      assert.ok(paths.length > 0);
      for (const p of paths) assert.ok(p === '/api/auth/me' || p.startsWith('/api/me'), `a call to ${p}`);
      const sockets = ws.sockets.map((s) => new URL(s.url).pathname);
      assert.deepEqual(sockets, ['/ws/me']);
      // Stage B: the waiting routes, named.
      assert.ok(!paths.includes(WAITING), `a call to ${WAITING}`);
      assert.ok(!sockets.includes('/ws/accounts'), 'a /ws/accounts socket');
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
    const { ws, meReads } = await renderLayout('/', () => ({ body: { ...ME_ADMIN, operations: [...ME_ADMIN.operations] } }), (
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
      for (const p of [...CLUSTER_CALLS, WAITING]) assert.ok(!paths.includes(p), `a call to ${p}`);
      assert.deepEqual(ws.on('/ws/accounts'), [], 'a /ws/accounts socket');
    });
  }
});

describe('TC-1022-12 a reconnect catches up a missed frame', () => {
  test('a role-less person on /profile gets view while /ws/me was down', async () => {
    let me: unknown = ME_NONE;
    const { r, ws, meReads } = await renderLayout('/profile', () => ({ body: me }), <Sentinel name="profile" />);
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
    ['admin', ME_ADMIN, 'ADMINISTRATOR'],
    ['operator', ME_OPERATOR, 'OPERATOR'],
    ['viewer', ME_VIEWER, 'VIEWER'],
    ['no role', ME_NONE, null],
    ['root', { ...ME_NONE, role: 'root' }, null],
  ];
  for (const [name, me, badge] of cases) {
    test(name, async () => {
      const { r, api, replaced } = await renderLayout('/profile', () => ({ body: me }), <Sentinel name="profile" />, (c) =>
        pathOf(c) === '/api/auth/logout' ? json(200, { status: 'ok' }) : undefined,
      );
      const header = r.container.querySelector('header');
      assert.ok(header);
      const who = (me as { name: string }).name;
      const link = Array.from(header.querySelectorAll('a')).find((a) => a.textContent === who);
      assert.equal(link?.getAttribute('href'), '/profile', 'the name links to Profile');
      const bar = header.textContent ?? '';
      for (const b of ['ADMINISTRATOR', 'OPERATOR', 'VIEWER']) assert.equal(bar.includes(b), b === badge, `badge ${b}`);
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

describe('TC-1022-15 the first-run banner needs setup.complete', () => {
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

// TC-1285-23 (the banner half): the banner reads setup.complete alone. Each
// crafted me also holds nodes.read, the read that reaches the console shell
// at all; one holding only setup.install_report sees no banner.
describe('TC-1285-23 the first-run banner needs setup.complete', () => {
  test('admin and a crafted setup.complete see it; operator, viewer, no role and setup.install_report do not', async () => {
    const shown: string[] = [];
    for (const [name, me] of [
      ['admin', ME_ADMIN],
      ['operator', ME_OPERATOR],
      ['viewer', ME_VIEWER],
      ['no role', ME_NONE],
      ['setup.complete', { ...ME_NONE, operations: opsNamed('nodes.read', 'setup.complete') }],
      ['setup.install_report', { ...ME_NONE, operations: opsNamed('nodes.read', 'setup.install_report') }],
    ] as const) {
      const { text } = await renderLayout('/', () => ({ body: me }), <Sentinel name={name} />, (c) =>
        pathOf(c) === '/api/setup/state' ? json(200, { completed: false, mode: 'router', installName: 'Mu' }) : undefined,
      );
      if (text().includes(BANNER)) shown.push(name);
    }
    assert.deepEqual(shown, ['admin', 'setup.complete']);
  });
});

describe('TC-1022-16 landing after sign-in', () => {
  for (const [name, user, setup, want] of [
    ['role-less', ME_NONE, { completed: true }, '/profile'],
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

// ----- Stage B: the Settings strip by operation, and the waiting badge -----

/** The Settings strip's tab texts, in order. */
const settingsTabs = (root: ParentNode) =>
  Array.from(root.querySelectorAll('nav[aria-label="Settings"] a')).map((a) => (a.textContent ?? '').trim());

/** The side nav's Settings link. */
const settingsLink = (root: ParentNode) => sideNav(root)?.querySelector('a[href="/settings"]') ?? null;

/** What the waiting count shows: the ACCOUNTS tab's text, the Settings link's name, the dot. */
function badge(root: ParentNode) {
  const link = settingsLink(root);
  const dot = link?.querySelector('[data-waiting-dot]') ?? null;
  return {
    tab: settingsTabs(root).find((t) => t.startsWith('ACCOUNTS')) ?? null,
    label: link?.getAttribute('aria-label') ?? null,
    dot: dot !== null,
    dotHidden: dot?.getAttribute('aria-hidden') ?? null,
  };
}

const SHOWING_2 = { tab: 'ACCOUNTS (2)', label: 'Settings, 2 people waiting', dot: true, dotHidden: 'true' };
const NOTHING = { tab: 'ACCOUNTS', label: null, dot: false, dotHidden: null };

/** A promise the test resolves when it chooses, for answers that arrive out of order. */
function deferred(): { promise: Promise<Response>; resolve: (r: Response) => void; reject: (e: unknown) => void } {
  let resolve!: (r: Response) => void;
  let reject!: (e: unknown) => void;
  const promise = new Promise<Response>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

/** Settles an answer the test holds back, inside act. */
async function answer(d: ReturnType<typeof deferred>, r: Response): Promise<void> {
  await act(async () => d.resolve(r));
  await settle();
}

/**
 * Drops sock, checks what shows before any reconnect with beforeReconnect,
 * then runs the reconnect timer openWS set, with the clock mocked: no wait.
 */
async function dropAndReconnect(sock: StubSocket, beforeReconnect: () => void = () => {}): Promise<void> {
  mock.timers.enable({ apis: ['setTimeout'] });
  try {
    act(() => sock.drop());
    beforeReconnect();
    mock.timers.tick(30_000);
  } finally {
    mock.timers.reset();
  }
  await settle();
}

/**
 * Renders the real layout and SettingsLayout at path as me(), with the
 * waiting read answered by waiting() at each call.
 */
async function renderSettings(
  path: string,
  me: () => unknown,
  waiting: () => Response | Promise<Response> = () => json(200, { waiting: 0 }),
  page: ReactNode = <Sentinel name="page" />,
  route: Route = () => undefined,
) {
  const l = await renderLayout(
    path,
    () => ({ body: me() }),
    <SettingsLayout>{page}</SettingsLayout>,
    (c) => (pathOf(c) === WAITING ? waiting() : route(c)),
  );
  const waitingReads = () => l.api.calls.filter((c) => pathOf(c) === WAITING).length;
  return { ...l, waitingReads };
}

/** An admin on /settings/cluster whose ACCOUNTS tab reads (2). */
async function adminShowing2() {
  let me: unknown = ME_ADMIN;
  let next: () => Response | Promise<Response> = () => json(200, { waiting: 2 });
  const l = await renderSettings('/settings/cluster', () => me, () => next());
  const [accounts] = l.ws.on('/ws/accounts');
  assert.ok(accounts, 'the console shell opened /ws/accounts');
  await accounts.open();
  assert.deepEqual(badge(l.r.container), SHOWING_2);
  return {
    ...l,
    accounts,
    setMe: (m: unknown) => {
      me = m;
    },
    setWaiting: (f: () => Response | Promise<Response>) => {
      next = f;
    },
  };
}

// Revised on purpose by TC-319-26 (geekdojo/geekdojo-brain#319): Profile is
// /profile, a page of its own with no Settings strip, and it opens its own
// /ws/me beside the layout's.
describe('TC-1022-02 role-less Profile', () => {
  test('a role-less account on /profile sees Profile and no Settings strip', async () => {
    const { r, api, ws } = await renderLayout('/profile', () => ({ body: ME_NONE }), <ProfilePage />, profileRoute());
    const waitingReads = () => api.calls.filter((c) => pathOf(c) === WAITING).length;
    assert.ok(r.container.querySelector('#your-account'), 'the Profile page mounted');
    assert.ok(r.container.querySelector('#appearance'), 'APPEARANCE is on Profile');
    assert.deepEqual(settingsTabs(r.container), []);
    for (const p of api.calls.map(pathOf)) assert.ok(p === '/api/auth/me' || p.startsWith('/api/me'), `a call to ${p}`);
    assert.ok(api.calls.some((c) => pathOf(c) === '/api/me/credentials'), 'Profile read its sign-in methods');
    assert.deepEqual(
      ws.sockets.map((s) => new URL(s.url).pathname),
      ['/ws/me', '/ws/me'],
    );
    assert.equal(waitingReads(), 0, `a call to ${WAITING}`);
    assert.deepEqual(ws.on('/ws/accounts'), [], 'a /ws/accounts socket');
  });
});

describe('TC-1022-03 /settings/accounts renders NoAccess without iam', () => {
  for (const path of ['/settings/accounts', '/settings/accounts/roles']) {
    for (const [name, me, shell] of [
      ['no role', ME_NONE, 'account'],
      ['viewer', ME_VIEWER, 'console'],
      ['operator', ME_OPERATOR, 'console'],
      ['admin', ME_ADMIN, 'page'],
    ] as const) {
      test(`${name} on ${path}`, async () => {
        const { r, text } = await renderSettings(path, () => me, undefined, <Sentinel name="accounts" />);
        const mounted = text().includes('SENTINEL accounts');
        assert.equal(mounted, shell === 'page', 'the page mounted');
        assert.equal(text().includes(NO_ACCESS_SENTENCE), shell !== 'page', 'NoAccess');
        assert.equal(sideNav(r.container) !== null, shell !== 'account', 'the side nav');
        if (shell !== 'page') assert.ok(!settingsTabs(r.container).some((t) => t.startsWith('ACCOUNTS')), 'an ACCOUNTS tab');
      });
    }
  }
});

describe('TC-1022-05 an unknown operation renders nothing that needs it', () => {
  // Unknown names, a known name with the wrong number, and the old capability
  // strings (geekdojo/geekdojo-brain#1285).
  const ODD = {
    ...ME_NONE,
    operations: [...NONE_OPS, { no: 900, name: 'View' }, { no: 2, name: 'accounts.read' }, { no: 2, name: 'nodes.read ' }, 'system', 'view'],
  } as unknown as CurrentUser;
  for (const path of ['/', '/profile']) {
    test(`on ${path}`, async () => {
      const { r, api, ws, text, waitingReads } = await renderSettings(path, () => ODD, undefined, <Sentinel name="page" />);
      assert.equal(sideNav(r.container), null, 'a side nav');
      if (path === '/') assert.ok(text().includes(NO_ACCESS_SENTENCE), 'NoAccess on /');
      else {
        // TC-319-26: the account shell renders /profile, and no Settings tab.
        assert.ok(text().includes('SENTINEL page'), 'the Profile route mounted');
        assert.deepEqual(settingsTabs(r.container), []);
      }
      for (const p of api.calls.map(pathOf)) assert.ok(p === '/api/auth/me' || p.startsWith('/api/me'), `a call to ${p}`);
      assert.equal(waitingReads(), 0, `a call to ${WAITING}`);
      assert.deepEqual(ws.on('/ws/accounts'), [], 'a /ws/accounts socket');
    });
  }
});

/** A page whose call the api refuses with 403, showing the sentence; it counts its mounts. */
let refusedMounts = 0;
function RefusedPage() {
  const [sentence, setSentence] = useState('');
  useEffect(() => {
    refusedMounts++;
  }, []);
  return (
    <>
      <p>SENTINEL refused</p>
      <button type="button" onClick={() => listBusTokens().catch((e) => setSentence(errorSentence(e, 'fallback')))}>
        TRY
      </button>
      <p>{sentence}</p>
    </>
  );
}

const REFUSED = "You can't manage accounts.";
const refuse403: Route = (c) => (pathOf(c) === '/api/bus/tokens' ? json(403, { error: REFUSED }) : undefined);

describe('TC-1022-06 an operation removed mid-session is followed after a 403', () => {
  test('case 1: an admin on /settings/accounts loses accounts.read', async () => {
    let me: unknown = ME_ADMIN;
    const { r, text, meReads } = await renderSettings('/settings/accounts', () => me, undefined, <RefusedPage />, refuse403);
    assert.ok(text().includes('SENTINEL refused'));
    assert.ok(settingsTabs(r.container).includes('ACCOUNTS'));
    me = { ...ME_ADMIN, operations: opsWithout(ADMIN_OPS, 'accounts.read') };
    const reads = meReads();
    await click(button(r.container, 'TRY'));
    assert.equal(meReads(), reads + 1, 'one me re-read after the 403');
    assert.ok(!text().includes('SENTINEL refused'), 'the page stayed mounted');
    assert.ok(text().includes(NO_ACCESS_SENTENCE), 'NoAccess');
    assert.ok(!settingsTabs(r.container).some((t) => t.startsWith('ACCOUNTS')), 'the ACCOUNTS tab');
  });

  test('case 2: an operator on /apps keeps the page and sees the sentence', async () => {
    refusedMounts = 0;
    const { r, text, meReads } = await renderLayout('/apps', () => ({ body: ME_OPERATOR }), <RefusedPage />, refuse403);
    assert.equal(refusedMounts, 1);
    const reads = meReads();
    await click(button(r.container, 'TRY'));
    assert.equal(meReads(), reads + 1, 'one me re-read after the 403');
    assert.ok(text().includes(REFUSED), 'the refused sentence');
    assert.equal(refusedMounts, 1, 'the page was remounted');
  });
});

describe('TC-1022-08 a /ws/me frame that grants a read swaps in the console shell', () => {
  test('a role-less person on /settings/cluster becomes a viewer', async () => {
    let me: unknown = ME_NONE;
    const { r, api, ws } = await renderSettings('/settings/cluster', () => me);
    assert.equal(sideNav(r.container), null);
    me = { ...ME_NONE, operations: VIEWER_OPS, roleNames: [{ id: 'viewer', name: 'Viewer' }] };
    const before = api.calls.length;
    await ws.on('/ws/me')[0].message({ type: 'me.changed' });
    assert.ok(sideNav(r.container), 'the side nav');
    assert.deepEqual(settingsTabs(r.container), ['CLUSTER', 'NODE ACCESS']);
    assert.equal(ws.on('/ws/jobs').length, 1, '/ws/jobs');
    assert.equal(ws.on('/ws/inventory').length, 1, '/ws/inventory');
    assert.ok(api.calls.slice(before).map(pathOf).includes('/api/nodes'), '/api/nodes after the swap');
    assert.deepEqual(ws.on('/ws/accounts'), [], 'a viewer opened /ws/accounts');
  });
});

describe('TC-1022-14 the Settings strip per role, through SettingsLayout and MeContext', () => {
  for (const [name, me, want] of [
    // TC-319-27: no PROFILE tab for anyone.
    ['admin', ME_ADMIN, ['ACCOUNTS', 'CLUSTER', 'NODE ACCESS']],
    ['operator', ME_OPERATOR, ['CLUSTER', 'NODE ACCESS']],
    ['viewer', ME_VIEWER, ['CLUSTER', 'NODE ACCESS']],
    ['no role', ME_NONE, []],
    ['the default null', undefined, []],
  ] as const) {
    test(name, async () => {
      assert.ok(SETTINGS_TABS.some((t) => t.href === '/settings/accounts'), 'the tab list holds ACCOUNTS');
      const ws = stubWebSocket();
      cleanups.push(ws.restore);
      const api = stubFetch(() => undefined);
      cleanups.push(api.restore);
      const layout = (
        <SettingsLayout>
          <p>PAGE</p>
        </SettingsLayout>
      );
      const r = await render(
        <PathnameContext.Provider value="/settings">
          {me === undefined ? layout : <MeContext.Provider value={me}>{layout}</MeContext.Provider>}
        </PathnameContext.Provider>,
      );
      cleanups.push(r.unmount);
      assert.deepEqual(settingsTabs(r.container), want);
      assert.ok(!settingsTabs(r.container).some((t) => t.includes('(')), 'a count on a tab');
      assert.ok(!api.calls.some((c) => pathOf(c) === WAITING), `a call to ${WAITING}`);
      assert.deepEqual(ws.on('/ws/accounts'), [], 'a /ws/accounts socket');
    });
  }
});

describe('TC-1022-27 the count shows and follows /ws/accounts', () => {
  test('an admin on /settings/cluster', async () => {
    let n = 2;
    const { r, ws, waitingReads } = await renderSettings('/settings/cluster', () => ME_ADMIN, () => json(200, { waiting: n }));
    const accounts = ws.on('/ws/accounts');
    assert.equal(accounts.length, 1, 'one /ws/accounts socket');
    assert.equal(waitingReads(), 0, 'a waiting read before the first onopen');
    assert.deepEqual(badge(r.container), NOTHING);

    await accounts[0].open();
    assert.equal(waitingReads(), 1, 'one read per onopen');
    assert.deepEqual(badge(r.container), SHOWING_2);

    n = 1;
    await accounts[0].message({ type: 'accounts.changed' });
    assert.equal(waitingReads(), 2, 'one read per frame');
    assert.deepEqual(badge(r.container), { tab: 'ACCOUNTS (1)', label: 'Settings, 1 person waiting', dot: true, dotHidden: 'true' });

    n = 0;
    await accounts[0].message({ type: 'accounts.changed' });
    assert.equal(waitingReads(), 3, 'one read per frame');
    assert.deepEqual(badge(r.container), NOTHING);
    assert.equal(ws.on('/ws/accounts').length, 1, 'one /ws/accounts socket');
  });
});

describe('TC-1022-28 who calls the waiting routes', () => {
  for (const [name, me] of [
    ['operator', ME_OPERATOR],
    ['viewer', ME_VIEWER],
  ] as const) {
    for (const path of ['/', '/settings']) {
      test(`case 1: ${name} on ${path}`, async () => {
        const { r, ws, waitingReads } = await renderSettings(path, () => me);
        await ws.on('/ws/me')[0].open();
        assert.equal(waitingReads(), 0, `a call to ${WAITING}`);
        assert.deepEqual(ws.on('/ws/accounts'), [], 'a /ws/accounts socket');
        assert.equal(badge(r.container).dot, false, 'the dot');
        assert.equal(badge(r.container).tab, null, 'an ACCOUNTS tab');
      });
    }
  }

  test('case 3: an admin loses accounts.read', async () => {
    const { r, ws, accounts, setMe, waitingReads } = await adminShowing2();
    setMe({ ...ME_ADMIN, operations: OPERATOR_OPS, roleNames: [{ id: 'operator', name: 'Operator' }] });
    await ws.on('/ws/me')[0].message({ type: 'me.changed' });
    const reads = waitingReads();
    assert.ok(accounts.closeCalls > 0, '/ws/accounts was closed');
    assert.equal(badge(r.container).dot, false, 'the dot');
    assert.equal(settingsLink(r.container)?.getAttribute('aria-label') ?? null, null, 'the Settings name');
    assert.equal(settingsLink(r.container)?.getAttribute('title'), 'Settings');
    await ws.on('/ws/me')[0].message({ type: 'me.changed' });
    assert.equal(waitingReads(), reads, 'a later waiting read');
    assert.equal(ws.on('/ws/accounts').length, 1, 'a second /ws/accounts socket');
  });

  test('case 4: an admin loses every role', async () => {
    const { r, ws, accounts, setMe, waitingReads, text } = await adminShowing2();
    setMe(ME_NONE);
    const reads = waitingReads();
    await ws.on('/ws/me')[0].message({ type: 'me.changed' });
    assert.equal(sideNav(r.container), null, 'the account shell');
    assert.ok(text().includes('PROFILE'));
    assert.ok(accounts.closeCalls > 0, '/ws/accounts was closed');
    await ws.on('/ws/me')[0].message({ type: 'me.changed' });
    assert.equal(waitingReads(), reads, 'a later waiting read');
    assert.equal(ws.on('/ws/accounts').length, 1, 'a later /ws/accounts socket');
  });

  test('case 5: a viewer gains accounts.read', async () => {
    let me: unknown = ME_VIEWER;
    const { r, ws, waitingReads } = await renderSettings('/', () => me, () => json(200, { waiting: 2 }));
    assert.deepEqual(ws.on('/ws/accounts'), []);
    me = { ...ME_VIEWER, operations: ADMIN_OPS, roleNames: [{ id: 'admin', name: 'Administrator' }] };
    await ws.on('/ws/me')[0].message({ type: 'me.changed' });
    const accounts = ws.on('/ws/accounts');
    assert.equal(accounts.length, 1, 'one /ws/accounts socket');
    assert.equal(waitingReads(), 0, 'a read before onopen');
    await accounts[0].open();
    assert.equal(badge(r.container).dot, true, 'the dot');
    assert.equal(badge(r.container).label, 'Settings, 2 people waiting');
  });
});

describe('TC-1022-29 the waiting count fails closed', () => {
  const failures: Array<[string, () => Response | Promise<Response>]> = [
    ['500', () => json(500, { error: 'x' })],
    ['423 signin_rules_differ', () => json(423, { error: "Sign-in rules don't match.", code: 'signin_rules_differ' })],
    ['a network failure', () => Promise.reject(new TypeError('Failed to fetch'))],
    ['403', () => json(403, { error: "You can't manage accounts." })],
  ];
  for (const [name, fail] of failures) {
    test(`(a) a frame's re-read answering ${name}`, async () => {
      const { r, accounts, setWaiting, meReads } = await adminShowing2();
      const reads = meReads();
      setWaiting(fail);
      await accounts.message({ type: 'accounts.changed' });
      assert.deepEqual(badge(r.container), NOTHING);
      assert.equal(meReads(), reads + (name === '403' ? 1 : 0), 'me re-reads');
    });
  }

  test('(b) a dropped socket hides the count at once; the reconnect reads it again', async () => {
    const { r, ws, accounts, setWaiting } = await adminShowing2();
    setWaiting(() => json(200, { waiting: 3 }));
    await dropAndReconnect(accounts, () => assert.deepEqual(badge(r.container), NOTHING, 'before the reconnect'));
    const again = ws.on('/ws/accounts');
    assert.equal(again.length, 2, '/ws/accounts reconnected');
    assert.deepEqual(badge(r.container), NOTHING, 'before the reconnect opens');
    await again[1].open();
    assert.deepEqual(badge(r.container), { tab: 'ACCOUNTS (3)', label: 'Settings, 3 people waiting', dot: true, dotHidden: 'true' });
  });

  test('(c) a read that outlives a drop shows nothing', async () => {
    const { r, ws, accounts, setWaiting } = await adminShowing2();
    const old = deferred();
    setWaiting(() => old.promise);
    await accounts.message({ type: 'accounts.changed' });
    await dropAndReconnect(accounts);
    // The old read answers after the drop, while no newer read has started.
    await answer(old, json(200, { waiting: 5 }));
    assert.deepEqual(badge(r.container), NOTHING, 'the read from before the drop');
    const fresh = deferred();
    setWaiting(() => fresh.promise);
    await ws.on('/ws/accounts')[1].open();
    assert.deepEqual(badge(r.container), NOTHING, 'before the read after the reconnect answers');
    await answer(fresh, json(200, { waiting: 3 }));
    assert.equal(badge(r.container).tab, 'ACCOUNTS (3)');
  });

  test('(d) reads that finish out of order: the newer count shows', async () => {
    const { r, accounts, setWaiting } = await adminShowing2();
    const first = deferred();
    const second = deferred();
    setWaiting(() => first.promise);
    await accounts.message({ type: 'accounts.changed' });
    setWaiting(() => second.promise);
    await accounts.message({ type: 'accounts.changed' });
    await answer(second, json(200, { waiting: 4 }));
    assert.equal(badge(r.container).tab, 'ACCOUNTS (4)');
    await answer(first, json(200, { waiting: 7 }));
    assert.equal(badge(r.container).tab, 'ACCOUNTS (4)', 'the older read overwrote the newer');
    assert.equal(badge(r.container).label, 'Settings, 4 people waiting');
  });
});

// TC-319-26 (geekdojo/geekdojo-brain#319; Bryce, 2026-11-30, note 1):
// Profile is a top-nav page. In both shells the top bar's name is a link to
// /profile, and the layout renders Profile at that path. (Next's Link
// navigates through its own router internals, not the context this test can
// supply, so the click is proved by the link's href.) NoAccess links to /profile (TC-1022-01 above), a role-less
// sign-in lands there (TC-1022-16 above), and routeNeed and sameAccess are
// access.test.ts's.
describe('TC-319-26 Profile is a top-nav page in both shells', () => {
  for (const [name, me, shell] of [
    ['console shell (admin)', ME_ADMIN, 'console'],
    ['account shell (no role)', ME_NONE, 'account'],
  ] as const) {
    test(name, async () => {
      // The name in the top bar links to /profile.
      const at = await renderLayout('/', () => ({ body: me }), <Sentinel name="home" />);
      const header = at.r.container.querySelector('header');
      assert.ok(header);
      const link = Array.from(header.querySelectorAll('a')).find((a) => a.textContent === me.name);
      assert.equal(link?.getAttribute('href'), '/profile');
      await at.r.unmount();

      // And /profile renders Profile in that shell.
      const { r } = await renderLayout('/profile', () => ({ body: me }), <ProfilePage />, profileRoute());
      assert.equal(sideNav(r.container) !== null, shell === 'console', 'the shell');
      assert.ok(r.container.querySelector('#your-account'), 'Profile rendered');
      assert.ok(!(r.container.textContent ?? '').includes(NO_ACCESS_SENTENCE), 'NoAccess on /profile');
    });
  }
});
