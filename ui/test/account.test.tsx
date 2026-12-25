// The DOM must exist before react-dom loads: keep this import first.
import { button, click, json, render, stubFetch, stubWebSocket, type Call, type Route } from './dom';
import assert from 'node:assert/strict';
import { afterEach, describe, test } from 'node:test';
import AccountPage from '../app/account/page';
import { APP_PASSKEY_LINK, BANNER_NO_ACCESS, PASSKEY_NUDGE } from '../components/profile/copy';
import type { CurrentUser } from '../lib/auth';
import { SIGN_IN_SENTENCES, type SignInReturn } from '../components/SignInLauncher';
import { win } from './dom-globals';
import { spyNavigation } from './passkey-stub';
import { ACCOUNT, APP_DOOR, ME_ACCOUNT, pathOf, profileRoute } from './profile-fixtures';

// "Your account" at the app door (geekdojo/geekdojo-brain#319, PR 4):
// TC-319-49, TC-319-50 and TC-319-57, on the real /account page at
// https://signin.ci.internal. Every render and click goes through
// test/dom.ts, which runs the forbidden-words DOM scan.

const cleanups: Array<() => Promise<void> | void> = [];
afterEach(async () => {
  while (cleanups.length) await cleanups.pop()?.();
});

const AT = 'https://signin.ci.internal/account';
const NEXT = '/api/auth/signin?action=test';
const ENDED = () => json(401, { error: 'Sign in again.' });

/** Answers /api/auth/me with me() (a 401 for null), then Profile's reads, then over. */
function accountRoute(me: () => CurrentUser | null = () => ME_ACCOUNT, over: Route = () => undefined): Route {
  const profile = profileRoute(() => ({ ...ACCOUNT, appDoor: APP_DOOR }), undefined, over);
  return (c) => {
    if (c.method === 'GET' && pathOf(c) === '/api/auth/me') {
      const m = me();
      return m ? json(200, m) : ENDED();
    }
    return profile(c);
  };
}

/** The real /account page at location. Navigation is recorded, never performed. */
async function mountAccount(route: Route = accountRoute(), location = AT) {
  win.happyDOM.setURL(location);
  cleanups.push(() => win.happyDOM.setURL('http://localhost/'));
  const nav = spyNavigation();
  cleanups.push(nav.restore);
  const ws = stubWebSocket();
  cleanups.push(ws.restore);
  const api = stubFetch(route);
  cleanups.push(api.restore);
  const r = await render(<AccountPage />);
  cleanups.push(r.unmount);
  return { r, api, ws, nav, text: () => r.container.textContent ?? '' };
}

const signInLink = (root: ParentNode) => root.querySelector('a[href="/api/auth/signin"]');
const sectionIDs = (root: ParentNode) => Array.from(root.querySelectorAll('section [id]')).map((e) => e.id);
const reads = (calls: Call[], p: string) => calls.filter((c) => c.method === 'GET' && pathOf(c) === p).length;
const changes = (calls: Call[]) => calls.filter((c) => c.method !== 'GET');

describe('TC-319-49 the "Your account" page', () => {
  test('signed out: SIGN IN goes to /api/auth/signin, and nothing else is read or opened', async () => {
    const { r, api, ws } = await mountAccount(accountRoute(() => null));
    const a = signInLink(r.container);
    assert.ok(a, 'SIGN IN');
    assert.equal((a.textContent ?? '').trim(), 'SIGN IN');
    assert.deepEqual(sectionIDs(r.container), [], 'a section while signed out');
    assert.deepEqual(
      api.calls.map((c) => pathOf(c)),
      ['/api/auth/me'],
    );
    assert.equal(ws.on('/ws/me').length, 0, '/ws/me opened while signed out');
  });

  test('signed in: YOUR ACCOUNT, the banner, SIGN-IN METHODS, REQUIRE A SECOND STEP, YOUR DEVICES, ADD A DEVICE and SESSIONS, with no APPEARANCE', async () => {
    const { r, text } = await mountAccount();
    assert.deepEqual(sectionIDs(r.container), ['your-account', 'sign-in-methods', 'require-second-step', 'your-devices', 'add-a-device', 'sessions']);
    assert.equal(r.container.querySelector('[role="status"]')?.textContent, BANNER_NO_ACCESS);
    assert.ok(!r.container.querySelector('#appearance'), 'APPEARANCE');
    assert.ok(!text().includes('Choose how Rasputin looks.'), 'APPEARANCE');
    assert.equal(signInLink(r.container), null, 'SIGN IN while signed in');
  });

  test('without a role there is no admin line', async () => {
    const { r, text } = await mountAccount();
    assert.ok(!r.container.querySelector('[data-admin-line]'), 'the admin line');
    assert.ok(!text().includes('To manage Rasputin'), text());
  });

  // TC-1290-26 / TC-1290-33: any role name, custom or Administrator, shows the line; the self operations keep the account shell.
  for (const roleNames of [[{ id: 'r-help', name: 'Helpers' }], [{ id: 'admin', name: 'Administrator' }]]) {
    test(`with the role name ${roleNames[0].name}, the account screen points to the console`, async () => {
      const { r } = await mountAccount(accountRoute(() => ({ ...ME_ACCOUNT, roles: [], roleNames, appAccess: 'none' })));
      assert.equal(r.container.querySelector('[data-admin-line]')?.textContent, 'To manage Rasputin, open https://ci.local on your home network.');
    });
  }

  test("with a role, the admin line names the cluster's own .local address", async () => {
    const { r } = await mountAccount(accountRoute(() => ({ ...ME_ACCOUNT, roles: ['admin'], roleNames: [{ id: 'admin', name: 'Administrator' }], appAccess: 'admin' })));
    assert.equal(
      r.container.querySelector('[data-admin-line]')?.textContent,
      'To manage Rasputin, open https://ci.local on your home network.',
    );
  });

  test('the nudge runs ADD A PASSKEY: it posts passkey and follows next', async () => {
    const { r, api, nav } = await mountAccount(
      accountRoute(undefined, (c) =>
        c.method === 'POST' && pathOf(c) === '/api/me/sign-in-methods' ? json(200, { next: NEXT }) : undefined,
      ),
    );
    const nudge = r.container.querySelector('[data-nudge]');
    assert.ok(nudge, 'the nudge');
    assert.ok((nudge.textContent ?? '').includes('Add a passkey for one-tap sign-in to apps'), nudge.textContent ?? '');
    assert.equal(PASSKEY_NUDGE, 'Add a passkey for one-tap sign-in to apps.');
    await click(button(nudge, 'ADD A PASSKEY'));
    const sent = changes(api.calls);
    assert.deepEqual(
      sent.map((c) => [c.method, pathOf(c), JSON.parse(c.body ?? '')]),
      [['POST', '/api/me/sign-in-methods', { method: 'passkey' }]],
    );
    assert.deepEqual(nav.calls, [NEXT]);
  });

  test('"Your account" offers no link to itself: no ADD A PASSKEY FOR APPS, though /api/me names the app door', async () => {
    const { r, text } = await mountAccount();
    assert.ok(!r.container.querySelector('[data-app-passkey]'));
    assert.ok(!text().includes(APP_PASSKEY_LINK));
  });
});

describe('TC-319-50 the session ends mid-view (F-319-10)', () => {
  test('every read answers 401 after a /ws/me frame: SIGN IN, never /login, and /ws/me is closed', async () => {
    let live = true;
    const route = accountRoute();
    const { r, ws, nav } = await mountAccount((c) => (live ? route(c) : ENDED()));
    assert.ok(r.container.querySelector('#your-account'), 'signed in first');
    const [sock] = ws.on('/ws/me');
    assert.ok(sock, '/ws/me opened');
    live = false;
    await sock.message({ type: 'me.changed' });
    assert.ok(signInLink(r.container), 'SIGN IN');
    assert.deepEqual(sectionIDs(r.container), [], 'a section after the session ended');
    assert.deepEqual(nav.calls, [], 'navigated');
    assert.equal(window.location.pathname, '/account');
    assert.ok(sock.closeCalls > 0, '/ws/me left open');
  });

  test('one read answering 401, the credential list, while me still answers: SIGN IN', async () => {
    let live = true;
    const { r, ws, nav } = await mountAccount(
      accountRoute(undefined, (c) => (!live && pathOf(c) === '/api/me/credentials' ? ENDED() : undefined)),
    );
    assert.ok(r.container.querySelector('#sign-in-methods'), 'signed in first');
    live = false;
    for (const s of ws.on('/ws/me')) await s.message({ type: 'me.changed' });
    assert.ok(signInLink(r.container), 'SIGN IN');
    assert.ok(!r.container.querySelector('#your-account'));
    assert.deepEqual(nav.calls, []);
  });
});

describe('TC-319-57 the return sentences at /account (F-319-01)', () => {
  const keys: SignInReturn[] = ['failed', 'expired', 'unavailable', 'action-failed', 'method-cancelled'];
  for (const key of keys) {
    test(`?signin=${key}`, async () => {
      const { r, api, text } = await mountAccount(accountRoute(), `${AT}?signin=${key}`);
      assert.ok(text().includes(SIGN_IN_SENTENCES[key]), 'the sentence');
      assert.ok(reads(api.calls, '/api/me/credentials') >= 1, 'the list is read');
      assert.ok(reads(api.calls, '/api/me') >= 1, 'the account is read');
      assert.ok(!r.container.querySelector('a[href^="/tasks"]'), 'a Tasks link');
    });
  }

  test('signed out after a failed sign-in: the sentence, with SIGN IN', async () => {
    const { r, text } = await mountAccount(accountRoute(() => null), `${AT}?signin=failed`);
    assert.ok(text().includes(SIGN_IN_SENTENCES.failed));
    assert.ok(signInLink(r.container));
  });

  test('an unknown key shows no sentence', async () => {
    const { text } = await mountAccount(accountRoute(), `${AT}?signin=nonsense`);
    for (const s of Object.values(SIGN_IN_SENTENCES)) assert.ok(!text().includes(s), s);
  });
});
