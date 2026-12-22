// The DOM must exist before react-dom loads: keep this import first.
import { json, render, settle, stubFetch, type Call } from './dom';
import assert from 'node:assert/strict';
import { afterEach, describe, mock, test } from 'node:test';
// Non-public Next path, as in test/shells.test.tsx (F-1005-32).
import { AppRouterContext, type AppRouterInstance } from 'next/dist/shared/lib/app-router-context.shared-runtime';
import SetupPage, { ADMIN_UNCHECKED } from '../app/(authed)/setup/page';
import * as api from '../lib/api';

// The wizard's administrator step and the removed remote-access step
// (geekdojo/geekdojo-brain#1023): the real /setup page over a recording
// fetch stub.

const cleanups: Array<() => Promise<void> | void> = [];
afterEach(async () => {
  while (cleanups.length) await cleanups.pop()?.();
});

const pathOf = (c: Call) => new URL(c.url, 'http://localhost').pathname;

function setupState(adminDone: boolean) {
  return {
    steps: [
      { id: 'admin_account', title: 'Administrator account', done: adminDone, required: true, detail: 'The first account created is the administrator.' },
      { id: 'install_name', title: 'Name your Rasputin', done: true, required: true },
      { id: 'trust', title: 'Verify PKI trust', done: true, required: false },
    ],
    completed: false,
    installName: 'Mu',
    hasUsers: adminDone,
    trustConfigured: true,
    mode: 'lan_peer',
    firewallCapable: false,
    consoleRootSet: false,
    clusterHostname: 'mu.local',
    clusterId: 'mu',
  };
}

// TC-1023-15's fixture carries ownRole, effectiveRoles and roleFrom
// (rewritten on purpose for geekdojo/geekdojo-brain#1197); effectiveRoles
// defaults to the own role alone.
function person(
  username: string,
  ownRole: string,
  signIn: string[],
  effectiveRoles: string[] = ownRole ? [ownRole] : [],
  roleFrom?: Record<string, string[]>,
) {
  return {
    id: `id-${username}`,
    username,
    displayName: username,
    email: `${username}@x.invalid`,
    emailConfirmed: true,
    enabled: true,
    ownRole,
    effectiveRoles,
    ...(roleFrom ? { roleFrom } : {}),
    appAccess: '',
    groupIds: null,
    waiting: false,
    designated: null,
    locked: false,
    signIn,
    codes: null,
    codesLow: false,
    lastSignIn: 0,
  };
}

/** Renders /setup with the accounts read answered by accounts. */
async function renderSetup(accounts: () => Response, adminDone = true) {
  const f = stubFetch((c) => {
    const p = pathOf(c);
    if (p === '/api/setup/state') return json(200, setupState(adminDone));
    if (p === '/api/accounts') return accounts();
    return undefined;
  });
  cleanups.push(f.restore);
  const noop = () => {};
  const router = { back: noop, forward: noop, refresh: noop, push: noop, prefetch: noop, replace: noop } as unknown as AppRouterInstance;
  const r = await render(
    <AppRouterContext.Provider value={router}>
      <SetupPage />
    </AppRouterContext.Provider>,
  );
  cleanups.push(r.unmount);
  await settle();
  const card = () => {
    const li = Array.from(r.container.querySelectorAll('ol > li')).find((x) => (x.textContent ?? '').includes('Administrator account'));
    assert.ok(li, 'the administrator card');
    return li;
  };
  /** Whether the card shows its done mark, the check, rather than the open circle. */
  const doneMark = () => {
    const icon = card().querySelector('svg');
    assert.ok(icon, 'the step mark');
    return (icon.getAttribute('class') ?? '').includes('lucide-check');
  };
  return { r, f, text: () => r.container.textContent ?? '', card, doneMark };
}

const PEOPLE = () =>
  json(200, { people: [person('bryce', 'admin', ['password', 'passkey', 'recovery_codes']), person('ann', '', ['password'])] });

describe('TC-1023-15 the administrator card (F-1167-53)', () => {
  test('one line per administrator with how they sign in; no passkey wording', async () => {
    const s = await renderSetup(PEOPLE);
    const card = s.card().textContent ?? '';
    assert.ok(card.includes('bryce: PASSWORD+PASSKEY+RECOVERY CODES'), card);
    assert.ok(!card.includes('ann'), 'a row for a non-administrator');
    assert.ok(!s.text().includes('passkey is registered'));
    assert.ok(!s.text().includes('Register a passkey'));
  });
});

// TC-1197-24: the list counts an administrator who holds the role only
// through a group, and not a person without it.
describe('TC-1197-24 the administrator card counts roles from groups', () => {
  test('Alice (own admin) and Bob (admin through a group) are listed; Carol (viewer) is not', async () => {
    const s = await renderSetup(() =>
      json(200, {
        people: [
          person('alice', 'admin', ['password', 'passkey']),
          person('bob', '', ['password'], ['admin'], { admin: ['Household admins'] }),
          person('carol', 'viewer', ['password']),
        ],
      }),
    );
    const items = Array.from(s.card().querySelectorAll('li')).map((li) => (li.textContent ?? '').trim());
    assert.deepEqual(items, ['alice: PASSWORD+PASSKEY', 'bob: PASSWORD']);
  });
});

describe('TC-1023-16 the administrator card when the accounts read fails', () => {
  for (const adminDone of [true, false]) {
    test(`503: can't check, no list (step done ${adminDone})`, async () => {
      const s = await renderSetup(() => json(503, { error: 'x' }), adminDone);
      const card = s.card().textContent ?? '';
      assert.ok(card.includes(ADMIN_UNCHECKED), card);
      assert.equal(ADMIN_UNCHECKED, "Rasputin can't check the administrator account right now.");
      assert.ok(!card.includes('NONE'));
      assert.equal(s.card().querySelectorAll('ul').length, 0);
      assert.equal(s.doneMark(), adminDone);
    });

    test(`403: nothing more (step done ${adminDone})`, async () => {
      const s = await renderSetup(() => json(403, { error: 'x' }), adminDone);
      const card = s.card().textContent ?? '';
      assert.ok(!card.includes(ADMIN_UNCHECKED), card);
      assert.equal(s.card().querySelectorAll('ul').length, 0);
      assert.equal(s.doneMark(), adminDone);
    });
  }
});

describe('TC-1023-17 no remote access (D19)', () => {
  test('no card, no ENROLL, no poll over ten minutes, no enroll call', async () => {
    const s = await renderSetup(PEOPLE);
    assert.ok(!/remote access/i.test(s.text()));
    assert.ok(!/ENROLL/.test(s.text()));
    mock.timers.enable({ apis: ['setTimeout', 'setInterval'] });
    try {
      mock.timers.tick(10 * 60 * 1000);
    } finally {
      mock.timers.reset();
    }
    await settle();
    assert.ok(!s.f.calls.some((c) => pathOf(c).startsWith('/api/jobs')), 'a /api/jobs read');
    assert.ok(!s.f.calls.some((c) => c.method === 'POST' && pathOf(c) === '/api/setup/mesh'), 'POST /api/setup/mesh');
    assert.ok(!('setupEnrollSelf' in api), 'lib/api.ts still exports setupEnrollSelf');
  });
});
