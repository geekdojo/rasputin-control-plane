// The DOM must exist before react-dom loads: keep this import first.
import { button, click, json, render, stubFetch, type Call, type Rendered } from './dom';
import { assertAbsent } from './dom-assert';
import assert from 'node:assert/strict';
import { afterEach, describe, test } from 'node:test';
import type { ReactElement } from 'react';
import type { App, Node } from '../lib/types';
import type { AppSSOState } from '../lib/app-sso';
import { AppSignIn } from '../components/AppSignIn';
import AppsPage from '../app/(authed)/apps/page';

// TC-1027-35: the app drawer's SIGN-IN section (geekdojo/geekdojo-brain#1027)
// against a fake api behind a stubbed fetch. render() and click() run the
// forbidden-words scan over what is shown, so every case below also proves it.

const APP_ID = '01JAPPID0000000000000000AB';
const JOB_ID = '01JJOBID0000000000000000CD';
const TOKEN = 'a'.repeat(64);
const ISSUER = 'https://signin.c1.internal/apps';
const SENTENCE =
  "People whose Rasputin sign-in name or email matches an account already in this app will sign in as that account. Check that app's accounts first.";
const ssoPath = `/api/apps/${APP_ID}/sso`;

function state(over: Partial<AppSSOState>): AppSSOState {
  return { on: true, delivery: 'env', client: 'confidential', issuer: ISSUER, clientId: `app-${APP_ID}`, ...over };
}

// fakeApi answers GET /sso with s, and POST /sso with a 409 confirm_needed
// until the token is sent, then 202 with the job.
function fakeApi(s: AppSSOState, extra?: (c: Call) => Response | undefined) {
  return stubFetch((c: Call) => {
    if (c.method === 'GET' && c.url === ssoPath) return json(200, s);
    if (c.method === 'POST' && c.url === ssoPath) {
      const body = JSON.parse(c.body ?? '{}') as { on: boolean; stateToken?: string };
      if (body.on && body.stateToken !== TOKEN) {
        return json(409, { error: SENTENCE, code: 'confirm_needed', correlationId: 'c1', stateToken: TOKEN });
      }
      return json(202, { job: JOB_ID });
    }
    return extra?.(c);
  });
}

let cleanup: Array<() => void | Promise<void>> = [];
afterEach(async () => {
  for (const c of cleanup.reverse()) await c();
  cleanup = [];
});

async function mount(ui: ReactElement, f: { restore: () => void }): Promise<Rendered> {
  cleanup.push(f.restore);
  const r = await render(ui);
  cleanup.push(r.unmount);
  return r;
}

function field(label: string): HTMLInputElement | null {
  return document.querySelector(`input[aria-label="${label}"]`);
}

describe('Apps drawer SIGN-IN (TC-1027-35)', () => {
  test('a manual app shows its issuer and client ID, each with a copy button, and no secret', async () => {
    const f = fakeApi(state({ delivery: 'manual', client: 'public' }));
    const r = await mount(<AppSignIn appId={APP_ID} appName="notes" />, f);
    assert.equal(field('ISSUER')?.value, ISSUER);
    assert.equal(field('CLIENT ID')?.value, `app-${APP_ID}`);
    button(r.container, 'Copy issuer');
    button(r.container, 'Copy client id');
    const text = r.container.textContent ?? '';
    assert.ok(!/secret/i.test(text), `a public app reads ${text}`);
  });

  test('an owner-secret app gets the line pointing to its secrets field', async () => {
    const f = fakeApi(state({ delivery: 'manual', client: 'owner-secret' }));
    const r = await mount(<AppSignIn appId={APP_ID} appName="notes" />, f);
    assert.ok(r.container.textContent?.includes('sign-in secret field under SECRETS'));
    assert.ok(field('CLIENT ID'));
    for (const el of Array.from(r.container.querySelectorAll('input'))) {
      assert.notEqual((el as HTMLInputElement).type, 'password', 'a secret field is rendered');
      assert.ok([ISSUER, `app-${APP_ID}`].includes((el as HTMLInputElement).value), `an input holds ${(el as HTMLInputElement).value}`);
    }
  });

  test('an env app has the switch and no owner-values panel', async () => {
    const f = fakeApi(state({ delivery: 'env', client: 'confidential' }));
    const r = await mount(<AppSignIn appId={APP_ID} appName="notes" />, f);
    assert.ok(r.container.textContent?.includes('SIGN-IN'));
    button(r.container, 'Sign-in with Rasputin accounts for notes');
    assertAbsent(field('ISSUER'), 'an env app shows an issuer');
    assertAbsent(field('CLIENT ID'), 'an env app shows a client ID');
    assert.equal(r.container.querySelectorAll('input').length, 0);
  });

  test('turning sign-in on opens the confirmation, and confirming resends its token', async () => {
    const f = fakeApi(state({ on: false }));
    const r = await mount(<AppSignIn appId={APP_ID} appName="notes" />, f);
    assert.ok(r.container.textContent?.includes('Uses its own login'));
    await click(button(r.container, 'Sign-in with Rasputin accounts for notes'));
    const dialog = document.querySelector('[aria-label="TURN ON SIGN-IN"]');
    assert.ok(dialog, 'no confirmation opened');
    assert.ok(dialog.textContent?.includes(SENTENCE));
    await click(button(document.body, 'TURN ON'));
    const posts = f.calls.filter((c) => c.method === 'POST').map((c) => JSON.parse(c.body ?? '{}'));
    assert.deepEqual(posts, [{ on: true }, { on: true, stateToken: TOKEN }]);
    assertAbsent(document.querySelector('[aria-label="TURN ON SIGN-IN"]'), 'the confirmation stayed open');
    assert.ok(r.container.textContent?.includes('Signs in with Rasputin accounts'));
    assert.ok(r.container.querySelector(`a[href="/tasks?id=${JOB_ID}"]`), 'no link to the task');
  });

  test('cancelling the confirmation sends nothing more', async () => {
    const f = fakeApi(state({ on: false }));
    const r = await mount(<AppSignIn appId={APP_ID} appName="notes" />, f);
    await click(button(r.container, 'Sign-in with Rasputin accounts for notes'));
    await click(button(document.body, 'CANCEL'));
    assert.equal(f.calls.filter((c) => c.method === 'POST').length, 1);
    assert.ok(r.container.textContent?.includes('Uses its own login'));
  });

  test('turning sign-in off asks nothing', async () => {
    const f = fakeApi(state({ on: true }));
    const r = await mount(<AppSignIn appId={APP_ID} appName="notes" />, f);
    await click(button(r.container, 'Sign-in with Rasputin accounts for notes'));
    assertAbsent(document.querySelector('[aria-label="TURN ON SIGN-IN"]'), 'the confirmation stayed open');
    assert.deepEqual(
      f.calls.filter((c) => c.method === 'POST').map((c) => JSON.parse(c.body ?? '{}')),
      [{ on: false }],
    );
  });
});

// The drawer shows the section for an app whose tile signs people in, and
// not for one that doesn't.
describe('Apps drawer wiring (TC-1027-35)', () => {
  const node: Node = {
    id: 'node-1', role: 'compute', hostname: 'node-1', agentVersion: 'dev',
    firstSeen: '2026-12-01T00:00:00Z', lastSeen: '2026-12-01T00:00:00Z', status: 'online',
  };
  function app(sso: boolean): App {
    return {
      id: APP_ID, name: 'notes', composeYaml: 'services: {}', targetNode: 'node-1', lastStatus: 'running',
      createdAt: '2026-12-01T00:00:00Z', updatedAt: '2026-12-01T00:00:00Z', ...(sso ? { sso: { urls: 'single' } } : {}),
    };
  }
  for (const sso of [true, false]) {
    test(sso ? 'an app with sign-in has the section' : 'an app without sign-in has none', async () => {
      const f = fakeApi(state({ delivery: 'manual', client: 'public' }), (c) => {
        if (c.method === 'GET' && c.url === '/api/apps') return json(200, [app(sso)]);
        if (c.method === 'GET' && c.url === '/api/nodes') return json(200, [node]);
        return undefined;
      });
      const r = await mount(<AppsPage />, f);
      await click(button(r.container, 'Details for notes'));
      assert.equal(document.body.textContent?.includes('SIGN-IN'), sso);
      assert.equal(f.calls.some((c) => c.url === ssoPath), sso);
    });
  }
});
