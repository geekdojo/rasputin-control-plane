// The DOM must exist before react-dom loads: keep this import first.
import { json, render, stubFetch, type Call, type Rendered } from './dom';
import assert from 'node:assert/strict';
import { afterEach, describe, test } from 'node:test';
import type { ReactElement } from 'react';
import { AccountScreen } from '../components/profile/AccountScreen';
import { ProfileScreen } from '../components/profile/ProfileScreen';
import type { MyApp } from '../lib/app-sso';
import { profileClient } from '../lib/profile';
import { ME_ACCOUNT, ME_PROFILE, pathOf, profileRoute } from './profile-fixtures';
import { assertAbsent } from './dom-assert';
import { assertVendorNeutral } from './vendor-words';

// TC-1029-33: Profile's and Your account's APPS block
// (geekdojo/geekdojo-brain#1029) over a mocked GET /api/me/apps: each app's
// name with its served sign-out lines, verbatim; nothing for []; the read
// failure's sentence when it fails; the same in both screens.

const APPS: MyApp[] = [
  { name: 'Photos', signOut: { reach: 'now', lines: ['Signing out ends its session now.', 'Not affected: App passwords and API keys.'] } },
  { name: 'Recipes', signOut: { reach: 'own_session', lines: ['Its own session continues until it ends there: 48 hours.'] } },
];
const READ_FAILED = 'Your apps could not be read. Reload the page to try again.';

let cleanup: Array<() => void | Promise<void>> = [];
afterEach(async () => {
  for (const c of cleanup.reverse()) await c();
  cleanup = [];
});

async function mount(ui: ReactElement, answer: (c: Call) => Response): Promise<Rendered> {
  const f = stubFetch(profileRoute(undefined, undefined, (c) => (c.method === 'GET' && pathOf(c) === '/api/me/apps' ? answer(c) : undefined)));
  cleanup.push(f.restore);
  const r = await render(ui);
  cleanup.push(r.unmount);
  return r;
}

const deps = { client: profileClient, go: () => {}, watch: () => () => {} };
const screens: Array<[string, () => ReactElement]> = [
  ['Profile', () => <ProfileScreen me={ME_PROFILE} returned={null} deps={deps} />],
  ['Your account', () => <AccountScreen returned={null} host="signin.ci.internal" deps={{ ...deps, getMe: async () => ME_ACCOUNT }} />],
];

describe('the APPS block (TC-1029-33)', () => {
  for (const [name, screen] of screens) {
    test(`${name}: two apps, each with its lines verbatim`, async () => {
      const r = await mount(screen(), () => json(200, APPS));
      const block = r.container.querySelector('#apps')?.closest('section');
      assert.ok(block, `${name} has no APPS block`);
      assert.equal(block.querySelector('#apps')?.textContent, 'APPS');
      const items = Array.from(block.querySelectorAll('li')).map((li) => Array.from(li.children).map((e) => e.textContent));
      assert.deepEqual(items, APPS.map((a) => [a.name, ...a.signOut.lines]));
      assertVendorNeutral(block.textContent ?? '');
    });

    test(`${name}: no app, no APPS block`, async () => {
      const r = await mount(screen(), () => json(200, []));
      assertAbsent(r.container.querySelector('#apps'), `${name} renders an APPS block for no app`);
      const labels = Array.from(r.container.querySelectorAll('section [id]')).map((e) => e.textContent);
      assert.ok(!labels.includes('APPS'), `${name} renders an empty APPS section`);
    });

    test(`${name}: a failed read says so`, async () => {
      const r = await mount(screen(), () => json(503, { error: 'Your apps could not be read. Try again.', code: 'apps_unread' }));
      assert.ok(r.container.querySelector('#apps'), `${name} hides the failure`);
      assert.ok(r.container.textContent?.includes(READ_FAILED));
    });
  }
});
