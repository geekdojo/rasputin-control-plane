// The DOM must exist before react-dom loads: keep this import first.
import { button, click, json, render, stubFetch, type Route } from './dom';
import assert from 'node:assert/strict';
import { afterEach, describe, test } from 'node:test';
import ProfilePage from '../app/(authed)/profile/page';
import type { CurrentUser } from '../lib/auth';
import { PRE_UPDATE_PROMPT } from '../lib/bridge';
import { MeContext } from '../lib/me-context';
import { spyNavigation, stubPasskey } from './passkey-stub';
import { ME_PROFILE, profileRoute } from './profile-fixtures';
import { assertAbsent } from './dom-assert';

// TC-1005-28 (geekdojo/geekdojo-brain#1005): the pre-update session's prompt,
// on the real Profile page, its home since geekdojo/geekdojo-brain#319 moved
// Profile from /settings to /profile. TC-319-33 (F-319-07): while
// me.preUpdate.needsPassword the prompt stands in for SIGN-IN METHODS, and
// REQUIRE A SECOND STEP, SIGN OUT EVERYWHERE ELSE and EDIT NAME are hidden.

const cleanups: Array<() => Promise<void> | void> = [];
afterEach(async () => {
  while (cleanups.length) await cleanups.pop()?.();
});

async function mountProfile(me: CurrentUser, route: Route = profileRoute()) {
  const api = stubFetch(route);
  cleanups.push(api.restore);
  const r = await render(
    <MeContext.Provider value={me}>
      <ProfilePage />
    </MeContext.Provider>,
  );
  cleanups.push(r.unmount);
  return { r, api, text: () => r.container.textContent ?? '' };
}

const hasButton = (root: ParentNode, name: string) =>
  Array.from(root.querySelectorAll('button')).some((b) => (b.textContent ?? '').trim() === name);

describe('TC-1005-28 / TC-319-33 the pre-update prompt on Profile', () => {
  test('needsPassword: the prompt replaces SIGN-IN METHODS, and the three controls are hidden', async () => {
    const { r, text } = await mountProfile({ ...ME_PROFILE, preUpdate: { needsPassword: true } });
    assert.ok(text().includes(PRE_UPDATE_PROMPT), 'the prompt');
    assert.ok(hasButton(r.container, 'SET YOUR PASSWORD'));
    assertAbsent(r.container.querySelector('#sign-in-methods'), 'SIGN-IN METHODS rendered');
    assertAbsent(r.container.querySelector('#require-second-step'), 'REQUIRE A SECOND STEP rendered');
    for (const b of ['SIGN OUT EVERYWHERE ELSE', 'EDIT NAME', 'TURN ON', 'ADD A PASSKEY', 'CHANGE PASSWORD']) {
      assert.ok(!hasButton(r.container, b), `${b} shown`);
    }
    assert.ok(r.container.querySelector('#your-account'), 'YOUR ACCOUNT still renders');
    assert.ok(r.container.querySelector('#appearance'), 'APPEARANCE still renders');
  });

  for (const [name, me] of [
    ['needsPassword false', { ...ME_PROFILE, preUpdate: { needsPassword: false } }],
    ['preUpdate absent', ME_PROFILE],
  ] as const) {
    test(`${name}: the sign-in methods and all three controls render, and no prompt`, async () => {
      const { r, text } = await mountProfile(me);
      assert.ok(!text().includes(PRE_UPDATE_PROMPT), 'the prompt');
      assert.ok(!hasButton(r.container, 'SET YOUR PASSWORD'));
      assert.ok(r.container.querySelector('#sign-in-methods'), 'SIGN-IN METHODS');
      assert.ok(r.container.querySelector('#require-second-step'), 'REQUIRE A SECOND STEP');
      for (const b of ['SIGN OUT EVERYWHERE ELSE', 'EDIT NAME', 'TURN ON']) assert.ok(hasButton(r.container, b), `${b} missing`);
    });
  }

  test('the prompt copy', () => {
    assert.equal(PRE_UPDATE_PROMPT, "Rasputin's sign-in changed. Set your password now; this session ends within seven days.");
  });

  test('the button runs the ceremony, then opens /login/bridge without signing out', async () => {
    const nav = spyNavigation();
    cleanups.push(nav.restore);
    const pk = stubPasskey();
    cleanups.push(pk.restore);
    const { r, api } = await mountProfile(
      { ...ME_PROFILE, preUpdate: { needsPassword: true } },
      profileRoute(undefined, undefined, ({ url }) => {
        if (url.endsWith('/api/auth/bridge/begin')) return json(200, { publicKey: { challenge: 'Y2hhbGxlbmdlLWNoYWxsZW5nZQ', rpId: 'localhost' } });
        if (url.endsWith('/api/auth/bridge/finish')) return json(200, { next: '/login/bridge' });
        return undefined;
      }),
    );
    await click(button(r.container, 'SET YOUR PASSWORD'));
    assert.equal(pk.calls(), 1, 'the ceremony ran');
    const finish = api.calls.find((c) => c.url.endsWith('/api/auth/bridge/finish'));
    assert.ok(finish && JSON.parse(finish.body ?? '{}').rawId, 'finish carried the assertion');
    assert.deepEqual(nav.calls, ['/login/bridge']);
    assert.equal(api.calls.filter((c) => c.url.includes('/api/auth/logout')).length, 0, 'the prompt signed out');
  });
});
