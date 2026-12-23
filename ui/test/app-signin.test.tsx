// The DOM must exist before react-dom loads: keep this import first.
import { button, click, json, render, stubFetch, type Call, type Rendered } from './dom';
import { assertAbsent } from './dom-assert';
import { UI_ROOT } from './forbidden-list';
import { assertVendorNeutral } from './vendor-words';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import path from 'node:path';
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
  return {
    on: true, delivery: 'env', client: 'confidential', issuer: ISSUER, clientId: `app-${APP_ID}`,
    signOut: { reach: 'now', lines: [] }, ...over,
  };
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

// TC-1028-12: the administrators-first window in the drawer
// (geekdojo/geekdojo-brain#1028). Open shows its line; closed shows the
// reopen button and its line, and clicking it submits app.sso_reopen_window
// for the app once; an app with no window shows neither.
describe('Apps drawer administrators first (TC-1028-12)', () => {
  const OPEN_LINE = 'Sign in to it first: until an app administrator has signed in once, only app administrators can.';
  const REOPEN = 'REOPEN FOR ADMINISTRATORS FIRST';
  const REOPEN_LINE = "Use this if the app didn't make its first administrator.";
  function withJobs(s: AppSSOState) {
    return fakeApi(s, (c) => {
      if (c.method === 'POST' && c.url === '/api/jobs') return json(202, { id: JOB_ID, kind: 'app.sso_reopen_window', status: 'queued' });
      return undefined;
    });
  }
  function reopenButton(root: HTMLElement): HTMLButtonElement | undefined {
    return Array.from(root.querySelectorAll('button')).find((b) => b.textContent?.trim() === REOPEN);
  }

  test('an open window shows its line and no reopen button', async () => {
    const f = withJobs(state({ adminsFirst: 'open' }));
    const r = await mount(<AppSignIn appId={APP_ID} appName="notes" />, f);
    const text = r.container.textContent ?? '';
    assert.ok(text.includes(OPEN_LINE), `open reads ${text}`);
    assertAbsent(reopenButton(r.container), 'an open window offers a reopen');
    assert.ok(!text.includes(REOPEN_LINE));
  });

  test('a closed window offers the reopen, which submits the job once', async () => {
    const f = withJobs(state({ adminsFirst: 'closed' }));
    const r = await mount(<AppSignIn appId={APP_ID} appName="notes" />, f);
    const text = r.container.textContent ?? '';
    assert.ok(text.includes(REOPEN_LINE), `closed reads ${text}`);
    assert.ok(!text.includes(OPEN_LINE));
    const b = reopenButton(r.container);
    assert.ok(b, 'no reopen button');
    await click(b);
    const jobs = f.calls.filter((c) => c.method === 'POST' && c.url === '/api/jobs').map((c) => JSON.parse(c.body ?? '{}'));
    assert.deepEqual(jobs, [{ kind: 'app.sso_reopen_window', spec: { appId: APP_ID } }]);
    assert.ok(r.container.textContent?.includes(OPEN_LINE), 'the drawer did not turn to open');
    assert.ok(r.container.querySelector(`a[href="/tasks?id=${JOB_ID}"]`), 'no link to the task');
  });

  test('an app with no window shows neither', async () => {
    const f = withJobs(state({}));
    const r = await mount(<AppSignIn appId={APP_ID} appName="notes" />, f);
    const text = r.container.textContent ?? '';
    assert.ok(!text.includes(OPEN_LINE) && !text.includes(REOPEN_LINE), `no window reads ${text}`);
    assertAbsent(reopenButton(r.container), 'an app with no window offers a reopen');
  });
});

// TC-1029-31: the drawer shows the api's sign-out lines verbatim and in
// order while sign-in is on, and none while it is off; no line in the drawer
// names the identity service's parts or says "signed out of all apps"
// (geekdojo/geekdojo-brain#1029).
describe('Apps drawer sign-out (TC-1029-31)', () => {
  const NOW = 'Signing out ends its session now.';
  const NOT_AFFECTED = 'Not affected: App passwords and API keys.';
  const OWN = 'Its own session continues until it ends there: 30 days.';
  function lines(root: HTMLElement): string[] {
    return Array.from(root.querySelectorAll('p, div'))
      .map((e) => e.textContent ?? '')
      .filter((t) => [NOW, NOT_AFFECTED, OWN].includes(t));
  }

  test('sign-in on renders the served lines, in order and verbatim', async () => {
    const f = fakeApi(state({ signOut: { reach: 'now', lines: [NOW, NOT_AFFECTED] } }));
    const r = await mount(<AppSignIn appId={APP_ID} appName="notes" />, f);
    const text = r.container.textContent ?? '';
    assert.ok(text.indexOf(NOW) >= 0 && text.indexOf(NOT_AFFECTED) > text.indexOf(NOW), `the drawer reads ${text}`);
    assert.deepEqual([...new Set(lines(r.container))], [NOW, NOT_AFFECTED]);
    assertVendorNeutral(text);
  });

  test('an own-session line renders verbatim', async () => {
    const f = fakeApi(state({ signOut: { reach: 'own_session', lines: [OWN] } }));
    const r = await mount(<AppSignIn appId={APP_ID} appName="notes" />, f);
    assert.ok(r.container.textContent?.includes(OWN));
  });

  test('sign-in off renders no sign-out line', async () => {
    const f = fakeApi(state({ on: false, signOut: { reach: 'now', lines: [NOW, NOT_AFFECTED] } }));
    const r = await mount(<AppSignIn appId={APP_ID} appName="notes" />, f);
    const text = r.container.textContent ?? '';
    assert.ok(!text.includes(NOW) && !text.includes(NOT_AFFECTED), `an app with sign-in off reads ${text}`);
  });

  test('lib/app-sso.ts holds no sign-out sentence of its own', () => {
    const src = readFileSync(path.join(UI_ROOT, 'lib', 'app-sso.ts'), 'utf8');
    assert.ok(!src.includes('Signing out') && !src.includes('Not affected'), 'lib/app-sso.ts writes a sign-out sentence');
  });
});

// TC-1029-32 (F-1028-11): with sign-in off, neither the administrators-first
// line nor the reopen button renders; with it on, they show as before.
describe('Apps drawer administrators first while off (TC-1029-32)', () => {
  const OPEN_LINE = 'Sign in to it first: until an app administrator has signed in once, only app administrators can.';
  const REOPEN = 'REOPEN FOR ADMINISTRATORS FIRST';
  const has = (root: HTMLElement) => ({
    line: root.textContent?.includes(OPEN_LINE) ?? false,
    button: Array.from(root.querySelectorAll('button')).some((b) => b.textContent?.trim() === REOPEN),
  });
  for (const on of [false, true]) {
    for (const w of ['open', 'closed'] as const) {
      test(`sign-in ${on ? 'on' : 'off'}, window ${w}`, async () => {
        const f = fakeApi(state({ on, adminsFirst: w }));
        const r = await mount(<AppSignIn appId={APP_ID} appName="notes" />, f);
        assert.deepEqual(has(r.container), { line: on && w === 'open', button: on && w === 'closed' });
      });
    }
  }
});
