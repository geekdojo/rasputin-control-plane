// The DOM must exist before react-dom loads: keep this import first.
import { button, click, json, render, stubFetch, type Call } from './dom';
import assert from 'node:assert/strict';
import { afterEach, describe, mock, test } from 'node:test';
// Non-public Next path, as in test/shells.test.tsx (F-1005-32).
import { AppRouterContext, type AppRouterInstance } from 'next/dist/shared/lib/app-router-context.shared-runtime';
import LoginPage from '../app/login/page';
import { NOT_READY_SENTENCE, SIGN_IN_SENTENCES } from '../components/SignInLauncher';
import { BRIDGE_OFFER } from '../lib/bridge';
import {
  API_UNREACHABLE_SENTENCE,
  FIRST_RUN_SENTENCE,
  NAME_DOWN_SENTENCE,
  STATUS_ERROR_SENTENCE,
  wrongHostSentence,
} from '../lib/login';
import { REPAIR_LINK_SENTENCE } from '../lib/repair';
import { spyNavigation } from './passkey-stub';
import { ME_ADMIN, ME_NONE } from './me-fixtures';

// /login's states (geekdojo/geekdojo-brain#1023): the real page, over a
// recording fetch stub, with a router that records where it was sent.

const cleanups: Array<() => Promise<void> | void> = [];
afterEach(async () => {
  while (cleanups.length) await cleanups.pop()?.();
});

const pathOf = (c: Call) => new URL(c.url, 'http://localhost').pathname;

/** A status answer: a body, an HTTP error, or a network failure. */
type StatusAnswer = { body: unknown } | { status: number; body: unknown } | 'reject';

const READY = { ready: true, firstRun: false, signInNameUp: true, wrongHost: false };
const FIRST_RUN = { ready: true, firstRun: true, signInNameUp: true, wrongHost: false };

/**
 * Renders /login at search, with GET /api/auth/status answered by status()
 * at each read and the bridge offered unless bridge is false.
 */
async function renderLogin(status: () => StatusAnswer, search = '', bridge = true) {
  window.history.replaceState(null, '', `/login${search}`);
  cleanups.push(() => window.history.replaceState(null, '', '/'));
  const api = stubFetch((c) => {
    const p = pathOf(c);
    if (p === '/api/auth/status') {
      const a = status();
      if (a === 'reject') throw new TypeError('Failed to fetch');
      return 'status' in a ? json(a.status, a.body) : json(200, a.body);
    }
    if (p === '/api/auth/bridge') return json(200, { offered: bridge });
    if (p === '/api/repair/state') return json(401, { error: 'x' });
    if (p === '/api/setup/state') return json(200, { completed: true });
    return undefined;
  });
  cleanups.push(api.restore);
  const replaced: string[] = [];
  const noop = () => {};
  const router = { back: noop, forward: noop, refresh: noop, push: noop, prefetch: noop, replace: (to: string) => replaced.push(to) } as unknown as AppRouterInstance;
  const r = await render(
    <AppRouterContext.Provider value={router}>
      <LoginPage />
    </AppRouterContext.Provider>,
  );
  cleanups.push(r.unmount);
  const c = r.container;
  return {
    c,
    api,
    replaced,
    text: () => c.textContent ?? '',
    statusReads: () => api.calls.filter((x) => pathOf(x) === '/api/auth/status').length,
    /** The hrefs of every link on the page. */
    hrefs: () => Array.from(c.querySelectorAll('a')).map((a) => a.getAttribute('href')),
    /** Whether a paragraph reads exactly s. */
    says: (s: string) => Array.from(c.querySelectorAll('p')).some((p) => (p.textContent ?? '') === s),
    link: (label: string) => Array.from(c.querySelectorAll('a')).find((a) => (a.textContent ?? '').trim() === label) ?? null,
  };
}

const hasTryAgain = (c: Element) => Array.from(c.querySelectorAll('button')).some((b) => (b.textContent ?? '').trim() === 'TRY AGAIN');

describe('TC-1023-01 wrong-host', () => {
  for (const facts of [
    { ready: true, firstRun: false },
    { ready: false, firstRun: true },
  ]) {
    test(`ready ${facts.ready}, first run ${facts.firstRun}`, async () => {
      const l = await renderLogin(() => ({ body: { ...facts, wrongHost: true, signInAt: 'https://bench.local', signInNameUp: true } }));
      assert.ok(l.says("Sign in at https://bench.local. This address can't be used to sign in."), l.text());
      assert.equal(wrongHostSentence('https://bench.local'), "Sign in at https://bench.local. This address can't be used to sign in.");
      assert.ok(l.hrefs().includes('/repair'), 'the repair link');
      assert.equal(l.c.querySelectorAll('input, form, textarea, select').length, 0);
      for (const h of ['/api/auth/signin', '/api/auth/signup', '/restore']) assert.ok(!l.hrefs().includes(h), `a link to ${h}`);
      assert.ok(!l.text().includes(BRIDGE_OFFER), 'the bridge offer');
    });
  }
});

describe('TC-1023-02 first run (F-1023-01)', () => {
  test('the sentence, SIGN IN, CREATE THE FIRST ACCOUNT and RESTORE FROM BACKUP', async () => {
    const l = await renderLogin(() => ({ body: FIRST_RUN }));
    assert.ok(l.says(FIRST_RUN_SENTENCE));
    assert.equal(FIRST_RUN_SENTENCE, 'The first account becomes the administrator.');
    assert.equal(l.link('SIGN IN')?.getAttribute('href'), '/api/auth/signin');
    assert.equal(l.link('CREATE THE FIRST ACCOUNT')?.getAttribute('href'), '/api/auth/signup');
    assert.equal(l.link('RESTORE FROM BACKUP →')?.getAttribute('href'), '/restore');
    assert.ok(!l.hrefs().includes('/repair'), 'a repair link');
    assert.equal(l.c.querySelectorAll('input, form').length, 0);
  });

  test('with ?signin=failed: the sentence above the state, and SIGN IN', async () => {
    const l = await renderLogin(() => ({ body: FIRST_RUN }), '?signin=failed');
    const ps = Array.from(l.c.querySelectorAll('p')).map((p) => p.textContent ?? '');
    const back = ps.indexOf(SIGN_IN_SENTENCES.failed);
    assert.equal(SIGN_IN_SENTENCES.failed, 'The sign-in did not complete. Sign in again.');
    assert.ok(back >= 0 && back < ps.indexOf(FIRST_RUN_SENTENCE), `the return sentence above the state: ${ps}`);
    assert.ok(l.link('SIGN IN'));
  });
});

describe('TC-1023-03 not ready; C20', () => {
  test('one read over ten minutes, one more on TRY AGAIN', async () => {
    let answer: unknown = { ready: false, firstRun: false };
    const l = await renderLogin(() => ({ body: answer }));
    mock.timers.enable({ apis: ['setTimeout', 'setInterval'] });
    try {
      mock.timers.tick(10 * 60 * 1000);
    } finally {
      mock.timers.reset();
    }
    assert.ok(l.says(NOT_READY_SENTENCE));
    assert.ok(hasTryAgain(l.c));
    assert.ok(l.hrefs().includes('/repair'));
    for (const h of ['/api/auth/signin', '/api/auth/signup']) assert.ok(!l.hrefs().includes(h), h);
    assert.equal(l.statusReads(), 1);

    answer = READY;
    await click(button(l.c, 'TRY AGAIN'));
    assert.equal(l.statusReads(), 2);
    assert.ok(l.link('SIGN IN'));
  });

  test('at first run: RESTORE FROM BACKUP, and no CREATE THE FIRST ACCOUNT', async () => {
    const l = await renderLogin(() => ({ body: { ready: false, firstRun: true } }));
    assert.ok(l.says(NOT_READY_SENTENCE));
    assert.ok(l.hrefs().includes('/restore'));
    assert.ok(!l.text().includes('CREATE THE FIRST ACCOUNT'));
    assert.ok(!l.hrefs().includes('/api/auth/signup'));
  });
});

describe('TC-1023-04 name down (F-1023-02)', () => {
  for (const firstRun of [false, true]) {
    test(`first run ${firstRun}`, async () => {
      let answer: unknown = { ready: true, signInNameUp: false, wrongHost: false, firstRun };
      const l = await renderLogin(() => ({ body: answer }));
      assert.ok(l.says(NAME_DOWN_SENTENCE), l.text());
      assert.equal(
        NAME_DOWN_SENTENCE,
        "Sign-in isn't reachable right now. Rasputin is still running; an administrator can see why on the alerts page.",
      );
      assert.ok(hasTryAgain(l.c));
      assert.ok(l.hrefs().includes('/repair'));
      for (const h of ['/api/auth/signin', '/api/auth/signup']) assert.ok(!l.hrefs().includes(h), h);
      assert.ok(!l.text().includes('CREATE THE FIRST ACCOUNT'));

      answer = { ...answer as object, signInNameUp: true };
      await click(button(l.c, 'TRY AGAIN'));
      assert.ok(l.link('SIGN IN'));
    });
  }
  // Fail closed: a status without the field reads name-down, never up.
  for (const firstRun of [false, true]) {
    test(`field absent, first run ${firstRun}`, async () => {
      const l = await renderLogin(() => ({ body: { ready: true, wrongHost: false, firstRun } }));
      assert.ok(l.says(NAME_DOWN_SENTENCE), l.text());
      assert.ok(hasTryAgain(l.c));
      assert.ok(l.hrefs().includes('/repair'));
      for (const h of ['/api/auth/signin', '/api/auth/signup']) assert.ok(!l.hrefs().includes(h), h);
      assert.ok(!l.text().includes('CREATE THE FIRST ACCOUNT'));
    });
  }
});

describe('TC-1023-05 ready', () => {
  test('SIGN IN and CREATE ACCOUNT, and nothing else', async () => {
    const l = await renderLogin(() => ({ body: READY }));
    assert.equal(l.link('SIGN IN')?.getAttribute('href'), '/api/auth/signin');
    assert.equal(l.link('CREATE ACCOUNT')?.getAttribute('href'), '/api/auth/signup');
    assert.ok(!l.text().includes('CREATE THE FIRST ACCOUNT'));
    assert.ok(!l.hrefs().includes('/restore'));
    assert.ok(!l.hrefs().includes('/repair'));
    assert.ok(!l.text().includes(REPAIR_LINK_SENTENCE));
    assert.ok(!hasTryAgain(l.c));
  });
});

describe('TC-1023-06 ?next=signup (F-1023-03)', () => {
  const cases: Array<[string, unknown, boolean]> = [
    ['ready', READY, true],
    ['first run', FIRST_RUN, true],
    ['not ready', { ready: false, firstRun: true }, false],
    ['name down', { ...READY, signInNameUp: false }, false],
    ['wrong host', { ...READY, wrongHost: true, signInAt: 'https://bench.local' }, false],
  ];
  for (const [name, body, goes] of cases) {
    test(name, async () => {
      const nav = spyNavigation();
      cleanups.push(nav.restore);
      const l = await renderLogin(() => ({ body }), '?next=signup');
      assert.deepEqual(nav.calls, goes ? ['/api/auth/signup'] : [], name);
      if (!goes) assert.ok(l.text().length > 'RASPUTIN'.length, 'the state shows');
    });
  }

  for (const [name, body] of cases) {
    for (const [who, user, dest] of [
      ['an administrator', ME_ADMIN, '/'],
      ['a role-less account', ME_NONE, '/settings'],
    ] as const) {
      test(`${who}, signed in, ${name}: routed on, never to the sign-up`, async () => {
        const nav = spyNavigation();
        cleanups.push(nav.restore);
        const l = await renderLogin(() => ({ body: { ...(body as object), user } }), '?next=signup');
        assert.deepEqual(nav.calls, []);
        assert.deepEqual(l.replaced, [dest]);
      });
    }
  }
});

const RAW = ['localhost', '8080', 'rasputin-api', 'Failed to fetch'];

describe('TC-1023-07 the api is unreachable', () => {
  test('the sentence and TRY AGAIN, no raw text, no links; TRY AGAIN reads once more', async () => {
    let answer: StatusAnswer = 'reject';
    const l = await renderLogin(() => answer);
    assert.ok(l.says(API_UNREACHABLE_SENTENCE), l.text());
    assert.equal(
      API_UNREACHABLE_SENTENCE,
      "Rasputin isn't answering. If it was just switched on or restarted, wait for it to finish starting, then try again.",
    );
    for (const w of RAW) assert.ok(!l.text().includes(w), w);
    for (const h of ['/api/auth/signin', '/api/auth/signup', '/restore']) assert.ok(!l.hrefs().includes(h), h);
    const before = l.statusReads();
    answer = { body: READY };
    await click(button(l.c, 'TRY AGAIN'));
    assert.equal(l.statusReads(), before + 1);
    assert.ok(l.link('SIGN IN'));
  });
});

describe('TC-1023-08 the status answers an error', () => {
  test('its own sentence, without the body or any way on', async () => {
    const l = await renderLogin(() => ({ status: 500, body: { error: 'auth: first-run check: database is locked' } }));
    assert.ok(l.says(STATUS_ERROR_SENTENCE), l.text());
    assert.equal(STATUS_ERROR_SENTENCE, "Rasputin couldn't check whether sign-in is ready. Try again.");
    assert.ok(hasTryAgain(l.c));
    assert.ok(!l.text().includes('database is locked'));
    assert.ok(!l.text().includes('CREATE THE FIRST ACCOUNT'));
    for (const h of ['/api/auth/signin', '/api/auth/signup', '/restore']) assert.ok(!l.hrefs().includes(h), h);
  });
});

describe('TC-1023-09 the bridge offer in each state (#1005)', () => {
  for (const [name, body, shown] of [
    ['first run', FIRST_RUN, true],
    ['not ready', { ready: false, firstRun: false }, true],
    ['name down', { ...READY, signInNameUp: false }, true],
    ['ready', READY, true],
    ['wrong host', { ...READY, wrongHost: true, signInAt: 'https://bench.local' }, false],
  ] as const) {
    test(name, async () => {
      const l = await renderLogin(() => ({ body }));
      assert.equal(l.text().includes(BRIDGE_OFFER), shown);
    });
  }
});
