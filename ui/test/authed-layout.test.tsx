// The DOM must exist before react-dom loads: keep this import first.
import { button, click, json, render, stubFetch, type Route } from './dom';
import { ADMIN_OPS } from './me-fixtures';
import assert from 'node:assert/strict';
import { afterEach, describe, test } from 'node:test';
import type { ReactNode } from 'react';
// The App Router's own context: the signed-in layout reads useRouter(), which
// throws outside a mounted router. Providing it is what lets the real layout
// render here, so its wiring runs instead of being restated in a test.
// Non-public Next path: Next publishes no way to give a test its router; if an upgrade moves this module, the test build (tsc -p tsconfig.test.json) fails until this import is updated (F-1005-32).
import { AppRouterContext, type AppRouterInstance } from 'next/dist/shared/lib/app-router-context.shared-runtime';
import AuthedLayout from '../app/(authed)/layout';
import ProfilePage from '../app/(authed)/profile/page';
import { getBridge, setFirstPassword } from '../lib/bridge';
import { stubPasskey } from './passkey-stub';

// The signed-in layout's session-end wiring (geekdojo/geekdojo-brain#1005).

const cleanups: Array<() => Promise<void> | void> = [];
afterEach(async () => {
  while (cleanups.length) await cleanups.pop()?.();
});

const ME = { sub: 's', name: 'b-1', roles: ['admin'], operations: ADMIN_OPS, roleNames: [{ id: 'admin', name: 'Administrator' }] };

/** Records router.replace instead of navigating. */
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

/** Renders the real signed-in layout at path, over route, around children. */
async function renderLayout(path: string, route: Route, children: ReactNode) {
  window.history.replaceState(null, '', path);
  cleanups.push(() => window.history.replaceState(null, '', '/'));
  const api = stubFetch(route);
  cleanups.push(api.restore);
  const { router, replaced } = fakeRouter();
  const r = await render(
    <AppRouterContext.Provider value={router}>
      <AuthedLayout>{children}</AuthedLayout>
    </AppRouterContext.Provider>,
  );
  cleanups.push(r.unmount);
  return { r, replaced, api };
}

describe('F-1005-30 the signed-in layout watches for an ended session', () => {
  test("a 401 on the layout's own poll sends the page to /login", async () => {
    const { replaced } = await renderLayout(
      '/',
      ({ url }) => {
        if (url.endsWith('/api/auth/me')) return json(200, ME);
        if (url.endsWith('/api/nodes')) return json(401, { error: 'x', code: 'unauthenticated' });
        return undefined;
      },
      <p>PAGE</p>,
    );
    // getMe answered 200, so only the session-end watcher can navigate.
    assert.deepEqual(replaced, ['/login']);
  });
});

// The prompt's home moved from /settings to /profile (geekdojo/geekdojo-brain#319).
describe('F-1005-31 a bridge 401 on /profile keeps the pre-update session', () => {
  test("the bridge's refusals answer 401 and the page stays", async () => {
    const pk = stubPasskey();
    cleanups.push(pk.restore);
    const expired = { error: 'That passkey step took too long. Try again.', code: 'bridge_expired' };
    const refused = { error: "That passkey isn't one this cluster knows.", code: 'passkey_refused' };
    let begin = expired;
    const { r, replaced, api } = await renderLayout(
      '/profile',
      ({ url, method }) => {
        if (url.endsWith('/api/auth/me')) return json(200, { ...ME, preUpdate: { needsPassword: true } });
        if (url.endsWith('/api/auth/bridge/begin')) {
          return begin === expired
            ? json(401, begin)
            : json(200, { publicKey: { challenge: 'Y2hhbGxlbmdlLWNoYWxsZW5nZQ', rpId: 'localhost' } });
        }
        if (url.endsWith('/api/auth/bridge/finish')) return json(401, refused);
        if (url.endsWith('/api/auth/bridge/password') && method === 'POST') return json(401, expired);
        if (url.endsWith('/api/auth/bridge') && method === 'GET') return json(401, expired);
        return undefined;
      },
      <ProfilePage />,
    );

    // begin answers 401 (bridge_expired).
    await click(button(r.container, 'SET YOUR PASSWORD'));
    assert.ok((r.container.textContent ?? '').includes(expired.error), 'the begin refusal is shown');

    // finish answers 401 (passkey_refused).
    begin = refused;
    await click(button(r.container, 'SET YOUR PASSWORD'));
    assert.ok((r.container.textContent ?? '').includes(refused.error), 'the finish refusal is shown');

    // The grant read and the password post answer 401 too.
    await assert.rejects(getBridge());
    assert.equal((await setFirstPassword('pw', 'a@b.c')).ok, false);

    assert.ok(api.calls.some((c) => c.url.endsWith('/api/auth/bridge/finish')), 'finish was called');
    assert.deepEqual(replaced, [], 'a bridge 401 sent the pre-update session to /login');
  });
});
