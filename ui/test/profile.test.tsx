// The DOM must exist before react-dom loads: keep this import first.
import { assertNoForbiddenWords, button, click, json, render, stubFetch, stubWebSocket, type, type Call, type Route } from './dom';
import assert from 'node:assert/strict';
import { readdirSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { afterEach, describe, test } from 'node:test';
import type { ReactNode } from 'react';
// Non-public Next paths, as in test/authed-layout.test.tsx (F-1005-32): Next
// publishes no way to give a test its router or pathname; if an upgrade moves
// these modules, the test build fails until the imports are updated.
import { AppRouterContext, type AppRouterInstance } from 'next/dist/shared/lib/app-router-context.shared-runtime';
import { PathnameContext, SearchParamsContext } from 'next/dist/shared/lib/hooks-client-context.shared-runtime';
import AuthedLayout from '../app/(authed)/layout';
import ProfilePage from '../app/(authed)/profile/page';
import SettingsLayout from '../app/(authed)/settings/layout';
import SettingsPage from '../app/(authed)/settings/page';
import {
  APP_PASSKEY_LINK,
  APP_PASSKEY_NOTE,
  BANNER_ACCESS,
  BANNER_NO_ACCESS,
  CHANGE_SENT,
  CLOCK_NOT_SET,
  CODES_WITH_SECOND_STEP,
  CODES_WITHOUT_SECOND_STEP,
  codesLowBanner,
  EMAIL_NOTE,
  METHODS_HEADER,
  PASSKEY_ADD_ON,
} from '../components/profile/copy';
import { NO_ACCESS_SENTENCE } from '../components/shell/NoAccess';
import { SETTINGS_SECTIONS, SETTINGS_TABS, settingsHref, type SettingsTab } from '../components/settings/routes';
import { SIGN_IN_SENTENCES } from '../components/SignInLauncher';
import type { CurrentUser } from '../lib/auth';
import { MeContext } from '../lib/me-context';
import { findForbidden } from '../lib/forbidden-words';
import type { ProfileCredential } from '../lib/profile';
import { properties, read, SRC } from '../identity-theme/test/theme-files';
import { forbiddenList, UI_ROOT } from './forbidden-list';
import { ME_ADMIN, ME_NONE } from './me-fixtures';
import { spyNavigation } from './passkey-stub';
import { ACCOUNT, APP_DOOR, APP_KEY, CODES, CREDENTIALS, HOME_KEY, ME_PROFILE, OLD_KEY, PASSWORD, pathOf, profileRoute, UNREAD_KEY } from './profile-fixtures';
import { assertAbsent } from './dom-assert';

// Profile at /profile (geekdojo/geekdojo-brain#319, PR 2): TC-319-27 to
// TC-319-32, TC-319-34 and TC-319-35; PR 4's TC-319-51. TC-319-26 is in shells.test.tsx and
// access.test.ts, TC-319-33 in preupdate-prompt.test.tsx. Every render and
// click goes through test/dom.ts, which runs the forbidden-words DOM scan.

const cleanups: Array<() => Promise<void> | void> = [];
afterEach(async () => {
  while (cleanups.length) await cleanups.pop()?.();
});

/** Records router navigation instead of performing it. */
function fakeRouter(): { router: AppRouterInstance; replaced: string[] } {
  const replaced: string[] = [];
  const noop = () => {};
  const router = {
    back: noop,
    forward: noop,
    refresh: noop,
    push: noop,
    prefetch: noop,
    replace: (to: string) => replaced.push(to),
  } as unknown as AppRouterInstance;
  return { router, replaced };
}

/** Profile on its own, under the me the layout would provide. Navigation is recorded. */
async function mountProfile(route: Route = profileRoute(), me: CurrentUser = ME_PROFILE, location = '/profile') {
  window.history.replaceState(null, '', location);
  cleanups.push(() => window.history.replaceState(null, '', '/'));
  const nav = spyNavigation();
  cleanups.push(nav.restore);
  const ws = stubWebSocket();
  cleanups.push(ws.restore);
  const api = stubFetch(route);
  cleanups.push(api.restore);
  const r = await render(
    <MeContext.Provider value={me}>
      <ProfilePage />
    </MeContext.Provider>,
  );
  cleanups.push(r.unmount);
  return { r, api, ws, nav, text: () => r.container.textContent ?? '' };
}

/** The real signed-in layout at location around ui, with me answered by me() at each read. */
async function mountAuthed(location: string, me: () => unknown, ui: ReactNode, route: Route = profileRoute()) {
  window.history.replaceState(null, '', location);
  cleanups.push(() => window.history.replaceState(null, '', '/'));
  const ws = stubWebSocket();
  cleanups.push(ws.restore);
  const api = stubFetch((c) => (pathOf(c) === '/api/auth/me' ? json(200, me()) : route(c)));
  cleanups.push(api.restore);
  const { router, replaced } = fakeRouter();
  const r = await render(
    <AppRouterContext.Provider value={router}>
      <PathnameContext.Provider value={location.split('?')[0]}>
        <SearchParamsContext.Provider value={new URLSearchParams()}>
          <AuthedLayout>{ui}</AuthedLayout>
        </SearchParamsContext.Provider>
      </PathnameContext.Provider>
    </AppRouterContext.Provider>,
  );
  cleanups.push(r.unmount);
  return { r, api, ws, replaced, text: () => r.container.textContent ?? '' };
}

/** The <section> holding the label with id. */
function section(root: ParentNode, id: string): HTMLElement {
  const s = root.querySelector(`#${id}`)?.closest('section');
  assert.ok(s, `no section #${id}`);
  return s as HTMLElement;
}

/** One kind's block in SIGN-IN METHODS. */
function group(root: ParentNode, name: string): HTMLElement {
  const g = root.querySelector(`[data-group="${name}"]`);
  assert.ok(g, `no ${name} group`);
  return g as HTMLElement;
}

/** One credential's row. */
function row(root: ParentNode, id: string): HTMLElement {
  const el = root.querySelector(`[data-credential="${id}"]`);
  assert.ok(el, `no row for ${id}`);
  return el as HTMLElement;
}

const buttonNames = (root: ParentNode) => Array.from(root.querySelectorAll('button')).map((b) => (b.textContent ?? '').trim());
const changes = (calls: Call[]) => calls.filter((c) => c.method !== 'GET');
const reads = (calls: Call[], p: string) => calls.filter((c) => c.method === 'GET' && pathOf(c) === p).length;

const NEXT = '/api/auth/signin?action=test';

describe('TC-319-27 Settings holds no user settings; the upgrade bookmark', () => {
  test('a console session at /settings is replaced by /settings/cluster, with no PROFILE tab', async () => {
    const { r, replaced } = await mountAuthed(
      '/settings',
      () => ME_ADMIN,
      <SettingsLayout>
        <SettingsPage />
      </SettingsLayout>,
      () => undefined,
    );
    assert.deepEqual(replaced, ['/settings/cluster']);
    const tabs = Array.from(r.container.querySelectorAll('nav[aria-label="Settings"] a')).map((a) => (a.textContent ?? '').trim());
    assert.deepEqual(tabs, ['ACCOUNTS', 'CLUSTER', 'NODE ACCESS']);
    assert.ok(!SETTINGS_TABS.some((t) => t.label === 'PROFILE' || t.href === '/settings'), 'a PROFILE tab in the list');
  });

  test('an account-shell session at /settings sees NoAccess, and nothing redirects', async () => {
    const { text, replaced } = await mountAuthed(
      '/settings',
      () => ME_NONE,
      <SettingsLayout>
        <SettingsPage />
      </SettingsLayout>,
      () => undefined,
    );
    assert.ok(text().includes(NO_ACCESS_SENTENCE));
    assert.deepEqual(replaced, []);
  });

  test('APPEARANCE renders on /profile, saying Rasputin and that sign-in pages always use Mission Control', async () => {
    const { r } = await mountProfile();
    const text = section(r.container, 'appearance').textContent ?? '';
    assert.ok(text.includes('Choose how Rasputin looks.'), text);
    assert.ok(text.includes('Sign-in pages always use Mission Control.'), text);
  });

  test('every in-app Settings link resolves: a tab and an anchor on it, or bare /settings, which goes on to CLUSTER', () => {
    const sources = (dir: string): string[] =>
      readdirSync(path.join(UI_ROOT, dir), { withFileTypes: true }).flatMap((e) => {
        const rel = path.join(dir, e.name);
        if (e.isDirectory()) return sources(rel);
        return /\.tsx?$/.test(e.name) && !/\.test\.tsx?$/.test(e.name) ? [rel] : [];
      });
    const links: Array<{ file: string; href: string }> = [];
    for (const file of [...sources('app'), ...sources('components')]) {
      const src = readFileSync(path.join(UI_ROOT, file), 'utf8');
      for (const m of src.matchAll(/(['"`])(\/settings[^'"`]*)\1/g)) links.push({ file, href: m[2] });
      for (const m of src.matchAll(/settingsHref\(\s*'([^']+)'\s*(?:,\s*'([^']+)'\s*)?\)/g)) {
        links.push({ file, href: settingsHref(m[1] as SettingsTab, m[2] as never) });
      }
    }
    assert.ok(links.some((l) => l.href === '/settings'), 'the side nav keeps /settings');
    const hrefs = SETTINGS_TABS.map((t) => t.href);
    for (const { file, href } of links) {
      const [p, anchor] = href.split('#');
      if (p === '/settings' && !anchor) continue;
      assert.ok(hrefs.includes(p), `${file}: ${href} is not a Settings tab`);
      if (anchor) assert.ok(SETTINGS_SECTIONS[p].includes(anchor), `${file}: #${anchor} is not on ${p}`);
    }
  });
});

describe('TC-319-28 YOUR ACCOUNT', () => {
  test('the sign-in name, the name with EDIT NAME, the email read-only, the role and app access', async () => {
    const { r } = await mountProfile();
    const s = section(r.container, 'your-account');
    const text = s.textContent ?? '';
    for (const want of [ACCOUNT.name, ACCOUNT.displayName, ACCOUNT.email, EMAIL_NOTE]) assert.ok(text.includes(want), `${want}: ${text}`);
    // geekdojo/geekdojo-brain#1290: the role line is me.roleNames' names.
    assert.ok(text.includes('RASPUTIN ROLEViewer'), `the role: ${text}`);
    assert.ok(text.includes('APPS & DEVICESUSER'), `the app access: ${text}`);
    assert.deepEqual(buttonNames(s), ['EDIT NAME'], 'the only control is EDIT NAME: the email has none');
    assert.equal(s.querySelectorAll('input').length, 0, 'an input before EDIT NAME');
  });

  test('without a role or read app access, both say so rather than guess', async () => {
    const { r } = await mountProfile(profileRoute(), { ...ME_PROFILE, roleNames: [], appAccess: undefined });
    const text = section(r.container, 'your-account').textContent ?? '';
    assert.ok(text.includes('RASPUTIN ROLENONE'), text);
    assert.ok(text.includes('APPS & DEVICES-'), text);
  });

  test('EDIT NAME sends the new name in the body only, and shows its outcome, never a Tasks link', async () => {
    const { r, api } = await mountProfile(
      profileRoute(undefined, undefined, (c) => (c.method === 'PATCH' ? json(202, { job: 'job-1' }) : undefined)),
    );
    await click(button(r.container, 'EDIT NAME'));
    const input = r.container.querySelector('input[aria-label="Your name"]') as HTMLInputElement;
    assert.equal(input.value, ACCOUNT.displayName);
    await type(input, 'Maya Q');
    await click(button(section(r.container, 'your-account'), 'SAVE'));
    const sent = changes(api.calls);
    assert.equal(sent.length, 1);
    assert.equal(sent[0].method, 'PATCH');
    assert.equal(sent[0].url, '/api/me', 'the name is not in the URL');
    assert.deepEqual(JSON.parse(sent[0].body ?? ''), { displayName: 'Maya Q' });
    assert.ok((r.container.textContent ?? '').includes(CHANGE_SENT));
    assertAbsent(r.container.querySelector('a[href^="/tasks"]'), 'a Tasks link');
  });
});

describe('TC-319-29 sign-in method states and the copy', () => {
  test('the header, the add-on sentence and the password row', async () => {
    const { r } = await mountProfile();
    const s = section(r.container, 'sign-in-methods');
    assert.ok((s.textContent ?? '').includes(METHODS_HEADER));
    assert.equal(METHODS_HEADER, 'Your password works everywhere. A passkey works where you made it.');
    assert.ok((group(s, 'PASSKEYS').textContent ?? '').includes(PASSKEY_ADD_ON));
    const pw = group(s, 'PASSWORD');
    assert.deepEqual(buttonNames(pw), ['CHANGE PASSWORD'], 'PASSWORD offers CHANGE PASSWORD and no REMOVE');
  });

  test("the add-on sentence is #219's rasputinPasskeyAddOn, character for character", () => {
    const bundle = properties(read(path.join(SRC, 'messages', 'messages_en.properties')));
    assert.equal(PASSKEY_ADD_ON, bundle.get('rasputinPasskeyAddOn'));
  });

  test('where a passkey works: HOME SIGN-IN, APP SIGN-IN, unknown, and no label when where is absent; used "-" until used', async () => {
    const { r } = await mountProfile();
    const want: Array<[ProfileCredential, string | null]> = [
      [HOME_KEY, 'HOME SIGN-IN'],
      [APP_KEY, 'APP SIGN-IN'],
      [OLD_KEY, 'where it works: unknown'],
      [UNREAD_KEY, null],
    ];
    for (const [c, label] of want) {
      const text = row(r.container, c.id).textContent ?? '';
      for (const l of ['HOME SIGN-IN', 'APP SIGN-IN', 'where it works: unknown']) {
        assert.equal(text.includes(l), l === label, `${c.id}: ${text}`);
      }
      assert.deepEqual(buttonNames(row(r.container, c.id)), ['RENAME', 'REMOVE']);
    }
    assert.ok((row(r.container, APP_KEY.id).textContent ?? '').includes('used -'), 'used - for a passkey never used');
    assert.ok(!(row(r.container, HOME_KEY.id).textContent ?? '').includes('used -'), 'used - for a passkey that was used');
  });

  test('SET UP shows only while the clock is set', async () => {
    const on = await mountProfile();
    assert.ok(buttonNames(group(on.r.container, 'AUTHENTICATOR APP')).includes('SET UP'));
    await on.r.unmount();
    const off = await mountProfile(profileRoute(() => ({ ...ACCOUNT, clockSet: false })));
    const g = group(off.r.container, 'AUTHENTICATOR APP');
    assert.ok(!buttonNames(g).includes('SET UP'), 'SET UP without the clock');
    assert.ok((g.textContent ?? '').includes(CLOCK_NOT_SET));
  });

  test('"N of M left", with the line for an account that holds a second step and one that does not', async () => {
    const withStep = await mountProfile();
    const g = group(withStep.r.container, 'RECOVERY CODES');
    assert.ok((g.textContent ?? '').includes('7 of 10 left'));
    assert.ok((g.textContent ?? '').includes(CODES_WITH_SECOND_STEP));
    assert.equal(CODES_WITH_SECOND_STEP, 'Stand in for your second step, or reset a forgotten password.');
    await withStep.r.unmount();
    const without = await mountProfile(profileRoute(undefined, () => [PASSWORD, CODES]));
    const t = group(without.r.container, 'RECOVERY CODES').textContent ?? '';
    assert.ok(t.includes(CODES_WITHOUT_SECOND_STEP) && !t.includes(CODES_WITH_SECOND_STEP), t);
    assert.equal(CODES_WITHOUT_SECOND_STEP, 'Reset a forgotten password.');
  });

  test('nothing says "backed up"', async () => {
    const { text } = await mountProfile();
    assert.doesNotMatch(text(), /backed[\s-]*up/i);
  });
});

describe('TC-319-30 the change URLs', () => {
  const methods: Array<[string, string, string]> = [
    ['PASSWORD', 'CHANGE PASSWORD', 'password'],
    ['PASSKEYS', 'ADD A PASSKEY', 'passkey'],
    ['SECURITY KEYS', 'ADD A SECURITY KEY', 'security_key'],
    ['AUTHENTICATOR APP', 'SET UP', 'authenticator_app'],
    ['RECOVERY CODES', 'MAKE NEW CODES', 'recovery_codes'],
  ];
  for (const [g, name, method] of methods) {
    test(`${name} posts ${method} and follows next`, async () => {
      const { r, api, nav } = await mountProfile(
        profileRoute(undefined, undefined, (c) =>
          c.method === 'POST' && pathOf(c) === '/api/me/sign-in-methods' ? json(200, { next: NEXT }) : undefined,
        ),
      );
      await click(button(group(r.container, g), name));
      const sent = changes(api.calls);
      assert.equal(sent.length, 1);
      assert.equal(sent[0].method, 'POST');
      assert.equal(pathOf(sent[0]), '/api/me/sign-in-methods');
      assert.deepEqual(JSON.parse(sent[0].body ?? ''), { method });
      assert.deepEqual(nav.calls, [NEXT]);
    });
  }

  test('REMOVE: 409, then CONFIRM, then DELETE with the token, then follows next', async () => {
    const { r, api, nav } = await mountProfile(
      profileRoute(undefined, undefined, (c) => {
        if (c.method !== 'DELETE') return undefined;
        const body = JSON.parse(c.body ?? '{}');
        return body.stateToken === 'tok-1'
          ? json(200, { next: NEXT })
          : json(409, { error: 'This sign-in method will be removed.', code: 'confirm_needed', stateToken: 'tok-1' });
      }),
    );
    await click(button(row(r.container, HOME_KEY.id), 'REMOVE'));
    const dialog = document.querySelector('[role="dialog"]');
    assert.ok(dialog, 'the confirm dialog');
    assert.ok((dialog.textContent ?? '').includes('This sign-in method will be removed.'));
    assert.deepEqual(nav.calls, [], 'navigated before CONFIRM');
    await click(button(dialog, 'CONFIRM'));
    const sent = changes(api.calls);
    assert.deepEqual(
      sent.map((c) => [c.method, pathOf(c), JSON.parse(c.body ?? '{}')]),
      [
        ['DELETE', `/api/me/credentials/${HOME_KEY.id}`, {}],
        ['DELETE', `/api/me/credentials/${HOME_KEY.id}`, { stateToken: 'tok-1' }],
      ],
    );
    assert.deepEqual(nav.calls, [NEXT]);
  });

  test('RENAME sends PATCH with the label in the body', async () => {
    const { r, api } = await mountProfile(
      profileRoute(undefined, undefined, (c) => (c.method === 'PATCH' ? json(202, { job: 'job-2' }) : undefined)),
    );
    await click(button(row(r.container, HOME_KEY.id), 'RENAME'));
    const input = row(r.container, HOME_KEY.id).querySelector('input') as HTMLInputElement;
    assert.equal(input.value, HOME_KEY.label);
    await type(input, 'Desk laptop');
    await click(button(row(r.container, HOME_KEY.id), 'SAVE'));
    const sent = changes(api.calls);
    assert.equal(sent.length, 1);
    assert.equal(sent[0].method, 'PATCH');
    assert.equal(sent[0].url, `/api/me/credentials/${HOME_KEY.id}`, 'the label is not in the URL');
    assert.deepEqual(JSON.parse(sent[0].body ?? ''), { label: 'Desk laptop' });
    assert.ok((r.container.textContent ?? '').includes(CHANGE_SENT));
  });
});

describe('TC-319-31 REMOVE limits come from the api; require a second step', () => {
  // A naive rule ("removable unless it is the last second step while a
  // second step is required") disagrees with every fixture here.
  const REFUSAL = 'This is your last second step, and your account requires one. Add another before you remove it.';
  test('REMOVE is disabled with removeRefusal exactly where removable is false, whatever requireMFA says', async () => {
    const creds: ProfileCredential[] = [
      PASSWORD,
      { ...HOME_KEY, removable: false, removeRefusal: REFUSAL },
      { ...APP_KEY, removable: true },
      { ...CODES, removable: false, removeRefusal: 'Recovery codes stay while your account requires a second step.' },
    ];
    for (const requireMFA of [false, true]) {
      const { r } = await mountProfile(profileRoute(() => ({ ...ACCOUNT, requireMFA }), () => creds));
      for (const c of creds.slice(1)) {
        const el = row(r.container, c.id);
        assert.equal(button(el, 'REMOVE').disabled, !c.removable, `${c.id} with requireMFA ${requireMFA}`);
        assert.equal((el.textContent ?? '').includes(c.removeRefusal ?? '\u0000'), !c.removable, `${c.id}'s sentence`);
      }
      await r.unmount();
    }
  });

  test('TURN ON with setup_needed shows the sentence and one button per method, each posting requireMFA: true', async () => {
    const SETUP = 'Add a passkey, security key or authenticator app to turn this on.';
    const methods = ['passkey', 'security_key', 'authenticator_app'];
    for (const method of methods) {
      const { r, api, nav } = await mountProfile(
        profileRoute(undefined, undefined, (c) => {
          if (c.method === 'PUT') return json(409, { error: SETUP, code: 'setup_needed', needs: 'second_step', methods, launch: '/api/me/sign-in-methods', requireMFA: true });
          if (c.method === 'POST') return json(200, { next: NEXT });
          return undefined;
        }),
      );
      const s = section(r.container, 'require-second-step');
      await click(button(s, 'TURN ON'));
      assert.deepEqual(JSON.parse(changes(api.calls)[0].body ?? ''), { on: true });
      assert.equal(pathOf(changes(api.calls)[0]), '/api/me/require-mfa');
      assert.ok((s.textContent ?? '').includes(SETUP), 'the api sentence');
      const names = { passkey: 'ADD A PASSKEY', security_key: 'ADD A SECURITY KEY', authenticator_app: 'SET UP AN AUTHENTICATOR APP' } as const;
      assert.deepEqual(buttonNames(s), ['TURN ON', ...methods.map((m) => names[m as keyof typeof names])]);
      await click(button(s, names[method as keyof typeof names]));
      const post = changes(api.calls)[1];
      assert.equal(pathOf(post), '/api/me/sign-in-methods');
      assert.deepEqual(JSON.parse(post.body ?? ''), { method, requireMFA: true });
      assert.deepEqual(nav.calls, [NEXT]);
      await r.unmount();
    }
  });

  test('TURN OFF, while it is on, sends on: false', async () => {
    const { r, api, nav } = await mountProfile(
      profileRoute(() => ({ ...ACCOUNT, requireMFA: true }), undefined, (c) => (c.method === 'PUT' ? json(200, { next: NEXT }) : undefined)),
    );
    await click(button(section(r.container, 'require-second-step'), 'TURN OFF'));
    assert.deepEqual(JSON.parse(changes(api.calls)[0].body ?? ''), { on: false });
    assert.deepEqual(nav.calls, [NEXT]);
  });
});

describe('TC-319-32 the return sentences at /profile', () => {
  for (const key of ['method-cancelled', 'action-failed'] as const) {
    test(`?signin=${key}`, async () => {
      const { r, api } = await mountProfile(profileRoute(), ME_PROFILE, `/profile?signin=${key}`);
      assert.ok((r.container.textContent ?? '').includes(SIGN_IN_SENTENCES[key]), 'the sentence');
      assert.equal(reads(api.calls, '/api/me/credentials'), 1, 'the list is read on mount');
      assertAbsent(r.container.querySelector('a[href^="/tasks"]'), 'a Tasks link');
    });
  }

  test('no ?signin=, no sentence', async () => {
    const { text } = await mountProfile();
    for (const s of Object.values(SIGN_IN_SENTENCES)) assert.ok(!text().includes(s), s);
  });
});

describe('TC-319-34 the role-less banner', () => {
  const banner = (root: ParentNode) => root.querySelector('[role="status"]');

  test('none: the waiting sentence; a /ws/me frame bringing user swaps it in place', async () => {
    let me: CurrentUser = { ...ME_NONE, appAccess: 'none' };
    const { r, ws } = await mountAuthed('/profile', () => me, <ProfilePage />);
    assert.equal(banner(r.container)?.textContent, BANNER_NO_ACCESS);
    me = { ...ME_NONE, appAccess: 'user' };
    for (const s of ws.on('/ws/me')) await s.message({ type: 'me.changed' });
    assert.equal(banner(r.container)?.textContent, BANNER_ACCESS);
    assert.equal(
      BANNER_NO_ACCESS,
      "Your account is ready, but an administrator hasn't given you access yet. Until then you can set up how you sign in. Ask an administrator to open Settings → Accounts.",
    );
    assert.equal(BANNER_ACCESS, 'You have access. Sign in to apps with this account.');
  });

  for (const [name, me] of [
    ['appAccess absent', { ...ME_NONE }],
    ['a role', { ...ME_PROFILE, appAccess: 'none' as const }],
  ] as const) {
    test(`${name}: no banner at all`, async () => {
      const { r } = await mountProfile(profileRoute(), me);
      assert.equal(banner(r.container), null);
      for (const s of [BANNER_ACCESS, BANNER_NO_ACCESS]) assert.ok(!(r.container.textContent ?? '').includes(s));
    });
  }
});

describe('TC-319-35 SESSIONS and live re-reads', () => {
  for (const [n, sentence] of [
    [1, 'Signed in on 1 browser.'],
    [3, 'Signed in on 3 browsers.'],
  ] as const) {
    test(sentence, async () => {
      const { r } = await mountProfile(profileRoute(() => ({ ...ACCOUNT, browsers: n })));
      assert.ok((section(r.container, 'sessions').textContent ?? '').includes(sentence));
    });
  }

  test('SIGN OUT EVERYWHERE ELSE posts end-others', async () => {
    const { r, api } = await mountProfile(profileRoute(undefined, undefined, (c) => (c.method === 'POST' ? json(202, { job: 'job-3' }) : undefined)));
    await click(button(r.container, 'SIGN OUT EVERYWHERE ELSE'));
    const sent = changes(api.calls);
    assert.deepEqual(
      sent.map((c) => [c.method, pathOf(c)]),
      [['POST', '/api/me/sessions/end-others']],
    );
    assert.ok((section(r.container, 'sessions').textContent ?? '').includes(CHANGE_SENT));
  });

  test('a /ws/me frame re-reads /api/me and /api/me/credentials, and shows what they now say', async () => {
    let creds = CREDENTIALS;
    const { r, api, ws } = await mountProfile(profileRoute(undefined, () => creds));
    const [sock] = ws.on('/ws/me');
    assert.ok(sock, 'Profile opened /ws/me');
    const before = [reads(api.calls, '/api/me'), reads(api.calls, '/api/me/credentials')];
    creds = CREDENTIALS.filter((c) => c.id !== HOME_KEY.id);
    await sock.message({ type: 'me.changed' });
    assert.deepEqual([reads(api.calls, '/api/me'), reads(api.calls, '/api/me/credentials')], [before[0] + 1, before[1] + 1]);
    assertAbsent(r.container.querySelector(`[data-credential="${HOME_KEY.id}"]`), 'the removed passkey is gone');
  });
});

describe('TC-319-51 the console\'s app-side passkey (F-319-12)', () => {
  test('with appDoor set, ADD A PASSKEY FOR APPS under PASSKEYS links to it, with its sentence', async () => {
    const { r } = await mountProfile(profileRoute(() => ({ ...ACCOUNT, appDoor: APP_DOOR })));
    const g = group(r.container, 'PASSKEYS');
    const link = Array.from(g.querySelectorAll('a')).find((a) => (a.textContent ?? '').trim() === APP_PASSKEY_LINK);
    assert.ok(link, 'ADD A PASSKEY FOR APPS');
    assert.equal(link.getAttribute('href'), APP_DOOR);
    assert.ok((g.textContent ?? '').includes(APP_PASSKEY_NOTE), g.textContent ?? '');
    assert.equal(APP_PASSKEY_NOTE, "Add a passkey for one-tap sign-in to apps. You'll sign in at the app sign-in page to add it.");
    assert.equal(APP_PASSKEY_LINK, 'ADD A PASSKEY FOR APPS');
  });

  for (const [name, account] of [
    ['appDoor null', { ...ACCOUNT, appDoor: null }],
    ['appDoor absent', ACCOUNT],
  ] as const) {
    test(`${name}: no ADD A PASSKEY FOR APPS and no sentence`, async () => {
      const { r, text } = await mountProfile(profileRoute(() => account));
      assert.ok(!r.container.querySelector('[data-app-passkey]'), 'ADD A PASSKEY FOR APPS');
      assert.ok(!text().includes(APP_PASSKEY_LINK));
      assert.ok(!text().includes(APP_PASSKEY_NOTE));
    });
  }
});

describe('geekdojo/geekdojo-brain#330 the codes-running-low banner', () => {
  const low = (remaining: number): ProfileCredential => ({ ...CODES, remaining, total: 12, low: true });
  const OPTED_IN = { ...ACCOUNT, requireMFA: true };
  /** The warning hint, found by its sentence's start; null when none shows. */
  const banner = (root: ParentNode) =>
    Array.from(root.querySelectorAll('p')).find((p) => (p.textContent ?? '').startsWith('You have ')) ?? null;

  // TC-330-05: the copy and count, above SIGN-IN METHODS; cleared by the
  // re-read after new codes; absent without low. render and the socket's
  // re-read run the DOM forbidden-words hook, and it is run again here.
  test('TC-330-05 with low, the warning reads its count above SIGN-IN METHODS', async () => {
    const { r } = await mountProfile(profileRoute(() => OPTED_IN, () => [PASSWORD, low(2)]));
    const b = banner(r.container);
    assert.ok(b, 'no banner with low');
    assert.equal(
      b.textContent,
      "You have 2 recovery codes left, and your account asks for a second step at every sign-in. Make new codes so that losing a device doesn't lock you out.",
    );
    const methods = section(r.container, 'sign-in-methods');
    assert.ok(b.compareDocumentPosition(methods) & Node.DOCUMENT_POSITION_FOLLOWING, 'the banner is not above SIGN-IN METHODS');
    assertNoForbiddenWords(r.container);
  });

  test('TC-330-05 one code left reads "1 recovery code"', async () => {
    const { r } = await mountProfile(profileRoute(() => OPTED_IN, () => [PASSWORD, low(1)]));
    assert.ok((banner(r.container)?.textContent ?? '').startsWith('You have 1 recovery code left, and your account'));
    assertNoForbiddenWords(r.container);
  });

  test('TC-330-05 the re-read after new codes clears it', async () => {
    let creds: ProfileCredential[] = [PASSWORD, low(2)];
    const { r, ws } = await mountProfile(profileRoute(() => OPTED_IN, () => creds));
    assert.ok(banner(r.container), 'no banner before');
    const [sock] = ws.on('/ws/me');
    assert.ok(sock, 'Profile opened /ws/me');
    creds = [PASSWORD, { ...CODES, remaining: 12, total: 12 }];
    await sock.message({ type: 'me.changed' });
    assert.equal(banner(r.container), null, 'the banner is still there after new codes');
    assertNoForbiddenWords(r.container);
  });

  test('TC-330-05 without low no banner renders', async () => {
    const { r } = await mountProfile(profileRoute(() => OPTED_IN, () => [PASSWORD, { ...CODES, remaining: 2, total: 12 }]));
    assert.equal(banner(r.container), null);
  });

  // TC-330-06: the sentence names no brand or engine for any count, and
  // takes the singular for one.
  test('TC-330-06 the sentence is brand-free for 0, 1 and 2', () => {
    for (const n of [0, 1, 2]) {
      const s = codesLowBanner(n);
      assert.deepEqual(findForbidden(forbiddenList, s), [], s);
      assert.ok(s.startsWith(n === 1 ? 'You have 1 recovery code left' : `You have ${n} recovery codes left`), s);
    }
  });
});
