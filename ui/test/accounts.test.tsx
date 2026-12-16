// The DOM must exist before react-dom loads: keep this import first.
import { button, click, json, render, settle, type, type Call } from './dom';
import assert from 'node:assert/strict';
import { afterEach, describe, test } from 'node:test';
import { act, useMemo, useState } from 'react';
import { PathnameContext, SearchParamsContext } from 'next/dist/shared/lib/hooks-client-context.shared-runtime';
import SettingsLayout from '../app/(authed)/settings/layout';
import SettingsAccountsPage from '../app/(authed)/settings/accounts/page';
import MeshLayout from '../app/(authed)/mesh/layout';
import { AccountsScreen } from '../components/accounts/AccountsScreen';
import { READ_FAILED } from '../components/accounts/useAccounts';
import { SideNav } from '../components/SideNav';
import { MeContext } from '../lib/me-context';
import { ME_ADMIN } from './me-fixtures';
import {
  accountsRoute,
  apiState,
  DES,
  DrivenSocket,
  frames,
  KIM,
  LOCKED,
  LOW,
  MAYA,
  ME,
  mountWith,
  NEWBIE,
  OFF,
  person,
  reopen,
  socket,
  type ApiState,
  type Mounted,
} from './accounts-harness';

// geekdojo/geekdojo-brain#1020 (Identity 6.2, the Accounts tab): the DOM
// halves of the test plan. Every render and click goes through test/dom.ts,
// which runs the forbidden-words DOM scan.

const cleanups: Array<() => Promise<void> | void> = [];
afterEach(async () => {
  while (cleanups.length) await cleanups.pop()?.();
});

async function mount(s: ApiState = apiState(), location = '/settings/accounts') {
  const goes: string[] = [];
  const m = await mountWith(location, accountsRoute(s), <AccountsScreen go={(n) => goes.push(n)} />);
  cleanups.push(m.unmount);
  return { ...m, goes };
}

const row = (m: Mounted, id: string) => {
  const r = m.container.querySelector(`tr[data-person="${id}"]`);
  assert.ok(r, `no row ${id}`);
  return r as HTMLElement;
};
const stateOf = (m: Mounted, id: string) => (row(m, id).querySelector('[data-state]')?.textContent ?? '').trim();
const reads = (calls: Call[], path: string) => calls.filter((c) => c.method === 'GET' && c.url.endsWith(path)).length;
const posts = (calls: Call[]) => calls.filter((c) => c.method === 'POST');
const bodyOf = (c: Call) => JSON.parse(c.body ?? '{}') as Record<string, unknown>;
const kinds = (c: Call) => ((bodyOf(c).changes as Array<{ kind: string }>) ?? []).map((x) => x.kind);

function dialog(label: string): HTMLElement {
  const d = document.querySelector(`[role="dialog"][aria-label="${label}"]`);
  assert.ok(d, `no dialog ${label}`);
  return d as HTMLElement;
}

function radio(root: ParentNode, label: string): HTMLInputElement {
  const r = root.querySelector(`input[type="radio"][aria-label="${label}"]`);
  assert.ok(r, `no radio ${label}`);
  return r as HTMLInputElement;
}

async function openDrawer(m: Mounted, username: string): Promise<HTMLElement> {
  await click(button(m.container, username));
  return dialog(username);
}

async function openGiveAccess(m: Mounted, p: { id: string; username: string }): Promise<HTMLElement> {
  await click(button(row(m, p.id), 'GIVE ACCESS…'));
  return dialog(`GIVE ACCESS TO ${p.username}`);
}

const confirmNeeded = (sentence: string, token = 't1') => json(409, { error: sentence, code: 'confirm_needed', stateToken: token });

describe('TC-1020-31 each STATE is a word', () => {
  test('OK, LOCKED with UNLOCK, TURNED OFF with ENABLE, waiting, designated and low codes', async () => {
    const m = await mount();
    assert.equal(stateOf(m, KIM.id), 'OK');
    assert.equal(stateOf(m, LOCKED.id), 'LOCKED');
    assert.equal(stateOf(m, OFF.id), 'TURNED OFF');
    assert.equal(stateOf(m, DES.id), 'ROLE STARTS AT NEXT SIGN-IN');
    assert.equal(stateOf(m, LOW.id), 'CODES RUNNING LOW');
    // UNLOCK only on the LOCKED row, ENABLE only on the TURNED OFF row.
    const withButton = (name: string) =>
      Array.from(m.container.querySelectorAll('tr[data-person]'))
        .filter((r) => Array.from(r.querySelectorAll('button')).some((b) => b.textContent?.trim() === name))
        .map((r) => r.getAttribute('data-person'));
    assert.deepEqual(withButton('UNLOCK'), [LOCKED.id]);
    assert.deepEqual(withButton('ENABLE'), [OFF.id]);
    // A waiting sign-up is listed under WAITING FOR ACCESS with GIVE ACCESS and DECLINE, not in PEOPLE.
    assert.ok(m.text().includes('WAITING FOR ACCESS (2)'));
    for (const p of [MAYA, NEWBIE]) {
      const r = row(m, p.id);
      assert.ok(button(r, 'GIVE ACCESS…') && button(r, 'DECLINE…'));
      assert.equal(r.querySelector('[data-state]'), null, 'a waiting row is not a PEOPLE row');
    }
    // Every state cell holds a word: never a colour or a dot alone.
    for (const r of Array.from(m.container.querySelectorAll('[data-state]'))) assert.match((r.textContent ?? '').trim(), /^[A-Z][A-Z -]+$/);
  });

  test('F-1020-16: lastSignIn 0 reads NONE IN 30 DAYS, never "never"', async () => {
    const m = await mount();
    const text = row(m, LOW.id).textContent ?? '';
    assert.ok(text.includes('NONE IN 30 DAYS'), text);
    assert.ok(!/never/i.test(m.text()));
    assert.ok((row(m, KIM.id).textContent ?? '').includes('2m ago'));
  });
});

describe('TC-1020-32 access defaults', () => {
  test('GIVE ACCESS opens with apps and devices User and role None; Viewer reads its sentence', async () => {
    const m = await mount();
    const d = await openGiveAccess(m, MAYA);
    assert.equal(radio(d, 'APPS & DEVICES: User').checked, true);
    assert.equal(radio(d, 'APPS & DEVICES: None').checked, false);
    assert.equal(radio(d, 'APPS & DEVICES: Administrator').checked, false);
    assert.equal(radio(d, 'RASPUTIN ROLE: None').checked, true);
    for (const r of ['Viewer', 'Operator', 'Admin']) assert.equal(radio(d, `RASPUTIN ROLE: ${r}`).checked, false);
    const viewer = radio(d, 'RASPUTIN ROLE: Viewer').closest('label');
    assert.ok((viewer?.textContent ?? '').includes('Sees the cluster, changes nothing'));
  });
});

describe('TC-1020-07 the email note names apps; the tick adds confirm_email', () => {
  test('unticked sends the grants without confirm_email; ticked adds it', async () => {
    const m = await mount();
    const d = await openGiveAccess(m, MAYA);
    const text = d.textContent ?? '';
    assert.ok(text.includes('maya · maya@example.com'), text);
    assert.ok(text.includes('This email address is theirs.'));
    assert.ok(text.includes("Immich, Vaultwarden and Mealie won't sign Maya in until Maya's email address is confirmed."), text);
    await click(button(d, 'GIVE ACCESS'));
    assert.deepEqual(kinds(posts(m.calls)[0]), ['accounts.grant_access']);
    assert.deepEqual((bodyOf(posts(m.calls)[0]).changes as unknown[])[0], {
      kind: 'accounts.grant_access',
      spec: { accountId: MAYA.id, level: 'user' },
    });
    await click(d.querySelector('input[aria-label="This email address is theirs."]') as HTMLElement);
    await click(button(d, 'GIVE ACCESS'));
    assert.deepEqual(kinds(posts(m.calls)[1]), ['accounts.grant_access', 'accounts.confirm_email']);
  });

  test('with no emailApps, no app sentence shows', async () => {
    const m = await mount(apiState({ status: { ...apiState().status, emailApps: [] } }));
    const d = await openGiveAccess(m, MAYA);
    assert.ok(!(d.textContent ?? '').includes("won't sign"));
    assert.ok((d.textContent ?? '').includes('This email address is theirs.'));
  });
});

describe('TC-1020-28 designation copy', () => {
  test('a designated row reads ROLE STARTS AT NEXT SIGN-IN; a privileged choice for a pending setup names when it starts', async () => {
    const m = await mount();
    assert.equal(stateOf(m, DES.id), 'ROLE STARTS AT NEXT SIGN-IN');
    const sentence = 'This role starts after Desmond Hume finishes setting up their account at the next sign-in.';
    const d = await openDrawer(m, DES.username);
    assert.ok(!(d.textContent ?? '').includes(sentence), 'no privileged choice is made yet');
    await click(radio(d, 'RASPUTIN ROLE: Admin'));
    assert.ok((d.textContent ?? '').includes(sentence));
    await click(radio(d, 'RASPUTIN ROLE: Viewer'));
    assert.ok(!(d.textContent ?? '').includes(sentence), 'Viewer is not privileged');
    await click(radio(d, 'APPS & DEVICES: Administrator'));
    assert.ok((d.textContent ?? '').includes(sentence), 'app administrator is privileged');
  });

  test('GIVE ACCESS to a waiting person whose setup is pending names it; one whose setup is done does not', async () => {
    const m = await mount();
    let d = await openGiveAccess(m, NEWBIE);
    await click(radio(d, 'RASPUTIN ROLE: Operator'));
    assert.ok((d.textContent ?? '').includes('This role starts after Newbie Stone finishes setting up their account at the next sign-in.'));
    await click(button(d, 'CANCEL'));
    d = await openGiveAccess(m, MAYA);
    await click(radio(d, 'RASPUTIN ROLE: Admin'));
    assert.ok(!(d.textContent ?? '').includes('This role starts after'));
  });

  test('no choice reads "Signs in with two steps." and no text reads ROLE WAITING FOR A SECOND STEP', async () => {
    const m = await mount();
    const d = await openGiveAccess(m, NEWBIE);
    await click(radio(d, 'RASPUTIN ROLE: Admin'));
    await click(radio(d, 'APPS & DEVICES: Administrator'));
    for (const t of [m.text(), d.textContent ?? '']) {
      assert.ok(!t.includes('Signs in with two steps.'));
      assert.ok(!t.includes('ROLE WAITING FOR A SECOND STEP'));
    }
  });
});

// The group of the given accessible name (aria-labelledby), as a sighted
// person and a screen reader both find it.
function group(root: ParentNode, name: string): HTMLElement {
  const g = Array.from(root.querySelectorAll('[role="group"]')).find((el) => {
    const by = el.getAttribute('aria-labelledby');
    return (by ? document.getElementById(by)?.textContent : el.getAttribute('aria-label'))?.trim() === name;
  });
  assert.ok(g, `no group ${name}`);
  return g as HTMLElement;
}

describe('TC-1020-02 own-role guard (DOM half)', () => {
  test("your own drawer shows your role as text, not a control, and shows the api's refusal as given", async () => {
    const own = "This can't be done to your own account.";
    const s = apiState({ post: () => json(403, { error: own, code: 'job_own_account' }) });
    const m = await mount(s);
    const d = await openDrawer(m, ME.username);
    assert.equal(d.querySelector('input[aria-label^="RASPUTIN ROLE: "]'), null, 'no role input in your own drawer');
    const held = group(d, 'RASPUTIN ROLE').textContent ?? '';
    assert.ok(held.includes('Admin'), held);
    assert.ok(held.includes("You can't change your own role."), held);
    for (const a of ['None', 'User', 'Administrator']) assert.equal(radio(d, `APPS & DEVICES: ${a}`).disabled, false);
    assert.ok(!radio(d, 'APPS & DEVICES: User').closest('fieldset')?.hasAttribute('disabled'));
    await click(radio(d, 'APPS & DEVICES: User'));
    await click(button(d, 'SAVE ACCESS'));
    assert.equal(posts(m.calls).length, 1);
    assert.deepEqual(kinds(posts(m.calls)[0]), ['accounts.grant_access'], 'no set_roles for your own account');
    assert.ok((d.textContent ?? '').includes(own));
  });

  test("another person's role control is enabled", async () => {
    const m = await mount();
    const d = await openDrawer(m, KIM.username);
    const admin = radio(d, 'RASPUTIN ROLE: Admin');
    assert.equal(admin.disabled, false);
    assert.ok(!admin.closest('fieldset')?.hasAttribute('disabled'));
  });
});

describe('TC-1020-38 the held role as a sighted person sees it', () => {
  function assertShown(el: HTMLElement) {
    for (let n: HTMLElement | null = el; n; n = n.parentElement) {
      assert.ok(!n.hasAttribute('hidden'), `hidden on ${n.tagName}`);
      assert.notEqual(n.getAttribute('aria-hidden'), 'true', `aria-hidden on ${n.tagName}`);
    }
  }

  test('role admin: the group reads Admin, its note and the reason, with no input, and nothing hides it', async () => {
    const m = await mount();
    const g = group(await openDrawer(m, ME.username), 'RASPUTIN ROLE');
    assert.equal(g.querySelectorAll('input').length, 0);
    const t = g.textContent ?? '';
    for (const want of ['Admin', 'Changes anything, including accounts.', "You can't change your own role."]) assert.ok(t.includes(want), t);
    assertShown(g);
  });

  test('role operator: the group reads Operator from person.role, not fixed text', async () => {
    const people = apiState().people.map((p) => (p.id === ME.id ? { ...p, role: 'operator' } : p));
    const m = await mount(apiState({ people }));
    const g = group(await openDrawer(m, ME.username), 'RASPUTIN ROLE');
    assert.equal(g.querySelectorAll('input').length, 0);
    const t = g.textContent ?? '';
    assert.ok(t.includes('Operator'), t);
    assert.ok(t.includes('Deploys and updates catalog apps, sets their secrets and runs system updates; sees the rest.'), t);
    assert.ok(!t.includes('Admin') && !t.includes('Changes anything'), t);
    assertShown(g);
  });
});

describe('TC-1020-33 the 409 round trip in the UI', () => {
  test('DELETE: the sentence, CANCEL sends nothing, CONFIRM resends with the token and links the Job', async () => {
    const sentence = "This deletes the account and ends the person's Rasputin sessions. Their data inside apps stays in those apps.";
    const s = apiState({
      post: (_c, b) => (b.stateToken === 't1' ? json(202, { job: 'j9' }) : confirmNeeded(sentence)),
    });
    const m = await mount(s);
    const d = await openDrawer(m, KIM.username);
    await click(button(d, 'DELETE'));
    assert.equal(dialog('CONFIRM').textContent?.includes(sentence), true);
    await click(button(dialog('CONFIRM'), 'CANCEL'));
    assert.equal(posts(m.calls).length, 1, 'CANCEL sends nothing more');
    assert.equal(document.querySelector('[aria-label="CONFIRM"]'), null);

    await click(button(d, 'DELETE'));
    await click(button(dialog('CONFIRM'), 'CONFIRM'));
    const sent = posts(m.calls);
    assert.equal(sent.length, 3);
    assert.deepEqual(bodyOf(sent[2]), { kind: 'accounts.delete', spec: { accountId: KIM.id }, stateToken: 't1' });
    const link = Array.from(d.querySelectorAll('a')).find((a) => a.textContent?.includes('Follow it in Tasks →'));
    assert.equal(link?.getAttribute('href'), '/tasks?id=j9');
  });
});

describe('TC-1020-09 reset password (DOM half)', () => {
  test('the 409 opens ConfirmModal, and the next answer navigates the browser', async () => {
    const next = '/api/auth/signin?action=accounts.reset_password';
    const s = apiState({
      post: (_c, b) =>
        b.stateToken === 'rt' ? json(200, { next }) : confirmNeeded("This replaces the person's password, so the old one stops working.", 'rt'),
    });
    const m = await mount(s);
    const d = await openDrawer(m, KIM.username);
    await type(d.querySelector('input[aria-label="Temporary password"]') as HTMLInputElement, 'temporary-horse-staple');
    await click(button(d, 'RESET PASSWORD'));
    assert.ok(dialog('CONFIRM').textContent?.includes('the old one stops working'));
    assert.deepEqual(m.goes, [], 'nothing navigates before the confirmation');
    await click(button(dialog('CONFIRM'), 'CONFIRM'));
    const sent = posts(m.calls);
    assert.equal(sent.length, 2);
    for (const c of sent) assert.ok(c.url.endsWith(`/api/accounts/${KIM.id}/reset-password`), c.url);
    assert.deepEqual(bodyOf(sent[1]), { password: 'temporary-horse-staple', stateToken: 'rt' });
    assert.deepEqual(m.goes, [next]);
  });
});

describe('TC-1020-34 the page and strip stay current', () => {
  const routes = ['/api/accounts', '/api/accounts/status', '/api/accounts/waiting'];

  test('a /ws/accounts frame re-reads all three; ten in a burst cost at most two reads each', async () => {
    const m = await mount();
    const before = routes.map((r) => reads(m.calls, r));
    await frames(socket('/ws/accounts'), { type: 'accounts.changed' });
    routes.forEach((r, i) => assert.equal(reads(m.calls, r), before[i] + 1, r));
    const mid = routes.map((r) => reads(m.calls, r));
    await frames(socket('/ws/accounts'), ...Array.from({ length: 10 }, () => ({ type: 'accounts.changed' })));
    routes.forEach((r, i) => {
      const n = reads(m.calls, r) - mid[i];
      assert.ok(n >= 1 && n <= 2, `${r} read ${n} times for a burst of ten`);
    });
  });

  test('the socket reconnecting re-reads all three', async () => {
    const m = await mount();
    const before = routes.map((r) => reads(m.calls, r));
    await reopen(socket('/ws/accounts'));
    routes.forEach((r, i) => assert.equal(reads(m.calls, r), before[i] + 1, r));
  });

  test("a frame that adds a waiting person updates the strip's N WAITING to match the list", async () => {
    const s = apiState();
    const m = await mount(s);
    assert.ok(m.text().includes('2 WAITING'));
    const third = person({ id: '7f3e0009', username: 'quill', email: 'quill@example.com', waiting: true, appAccess: '', emailConfirmed: false });
    s.people = [...s.people, third];
    s.waiting = 3;
    await frames(socket('/ws/accounts'), { type: 'accounts.changed' });
    assert.ok(m.text().includes('3 WAITING'), m.text());
    assert.ok(m.text().includes('WAITING FOR ACCESS (3)'));
    assert.ok(row(m, third.id));
  });

  test('after an UNLOCK Job succeeds on /ws/jobs, the row no longer shows LOCKED, with no reload', async () => {
    const s = apiState({ post: () => json(202, { job: 'ju' }) });
    const m = await mount(s);
    await click(button(row(m, LOCKED.id), 'UNLOCK'));
    assert.deepEqual(bodyOf(posts(m.calls)[0]), { kind: 'accounts.unlock', spec: { accountId: LOCKED.id } });
    s.people = s.people.map((p) => (p.id === LOCKED.id ? { ...p, locked: false } : p));
    const before = routes.map((r) => reads(m.calls, r));
    // Another job's end, and the followed job's progress, read nothing.
    await frames(socket('/ws/jobs'), { type: 'succeeded', jobId: 'other', ts: '' }, { type: 'step_started', jobId: 'ju', ts: '' });
    routes.forEach((r, i) => assert.equal(reads(m.calls, r), before[i], r));
    assert.equal(stateOf(m, LOCKED.id), 'LOCKED');
    await frames(socket('/ws/jobs'), { type: 'succeeded', jobId: 'ju', ts: '' });
    routes.forEach((r, i) => assert.equal(reads(m.calls, r), before[i] + 1, r));
    assert.equal(stateOf(m, LOCKED.id), 'OK');
  });
});

describe('TC-1020-35 error display', () => {
  for (const [status, sentence] of [
    [403, "Your role doesn't allow that."],
    [423, 'The sign-in rules differ from what Rasputin set, so changes are paused.'],
    [503, "Rasputin can't read the accounts right now. Try again."],
  ] as const) {
    test(`a ${status} shows the api's sentence as given and no rows`, async () => {
      const m = await mount(apiState({ refuse: () => json(status, { error: sentence, code: 'x' }) }));
      assert.ok(m.text().includes(sentence), m.text());
      assert.equal(m.container.querySelectorAll('tr[data-person]').length, 0);
      assert.ok(!m.text().includes('→'));
    });
  }

  test('a network failure shows the fallback sentence and no rows', async () => {
    const base = accountsRoute(apiState());
    const m = await mountWith('/settings/accounts', (c) => {
      if (c.method === 'GET' && /\/api\/accounts/.test(c.url)) throw new TypeError('Failed to fetch');
      return base(c);
    }, <AccountsScreen go={() => {}} />);
    cleanups.push(m.unmount);
    assert.ok(m.text().includes(READ_FAILED));
    assert.equal(m.container.querySelectorAll('tr[data-person]').length, 0);
  });

  test('a refused re-read clears the rows it showed', async () => {
    const s = apiState();
    const m = await mount(s);
    assert.ok(m.container.querySelectorAll('tr[data-person]').length > 0);
    s.refuse = () => json(503, { error: "Rasputin can't read the accounts right now. Try again.", code: 'accounts_unavailable' });
    await frames(socket('/ws/accounts'), { type: 'accounts.changed' });
    assert.equal(m.container.querySelectorAll('tr[data-person]').length, 0);
  });
});

describe('TC-1020-36 the strips after the StatusStrip extraction', () => {
  test('the Accounts strip shows SIGN-IN, both doors, N PEOPLE and N WAITING from /api/accounts/waiting', async () => {
    const s = apiState({
      waiting: 2,
      status: { ...apiState().status, doors: [...apiState().status.doors.slice(0, 1), { name: 'app', host: 'https://signin.bench.internal', state: 'unknown' }] },
    });
    const m = await mount(s);
    const t = m.text();
    for (const want of ['SIGN-IN READY', 'HOME https://bench.local UP', 'APPS https://signin.bench.internal UNKNOWN', '8 PEOPLE', '2 WAITING'])
      assert.ok(t.includes(want), `${want} in ${t}`);
    s.status = { ...s.status, doors: [{ name: 'home', host: 'https://bench.local', state: 'down' }] };
    s.waiting = 5;
    await frames(socket('/ws/accounts'), { type: 'accounts.changed' });
    assert.ok(m.text().includes('HOME https://bench.local DOWN'));
    assert.ok(m.text().includes('5 WAITING'), 'N WAITING is the waiting route, not the list');
  });

  test('the Mesh layout still shows login server, user, backend and an error line', async () => {
    const env = {
      backend: 'mock',
      loginServer: 'https://mesh.bench.local',
      defaultUser: 'rasputin',
      state: { drift: false, pending: false, lastApplied: '' },
    };
    const m = await mountWith(
      '/mesh',
      (c) => {
        if (c.url.endsWith('/api/mesh/state')) return json(200, env);
        if (c.url.endsWith('/api/mesh/apply')) return json(500, { error: 'The mesh could not be applied.' });
        return undefined;
      },
      <MeshLayout>
        <p>PAGE</p>
      </MeshLayout>,
    );
    cleanups.push(m.unmount);
    const strip = Array.from(m.container.querySelectorAll('div')).find((d) => d.firstElementChild?.textContent?.startsWith('login server:'));
    assert.ok(strip, 'the strip renders');
    assert.equal(strip.textContent, 'login server: https://mesh.bench.local · user: rasputin · backend: mock');
    await click(button(m.container, 'APPLY'));
    assert.ok((strip.textContent ?? '').includes('The mesh could not be applied.'), strip.textContent ?? '');
  });
});

describe('TC-1020-05 no name or email in any URL', () => {
  test('loading, filtering, opening a drawer and every action keep names and emails out of URLs', async () => {
    const s = apiState({
      post: (_c, b) => (b.stateToken || b.changes ? json(202, { job: 'j5' }) : confirmNeeded('Confirm this.', 'tk')),
    });
    const m = await mount(s);
    await type(m.container.querySelector('input[aria-label="Filter people"]') as HTMLInputElement, 'kimber@example');
    assert.deepEqual(
      Array.from(m.container.querySelectorAll('tr[data-person]')).map((r) => r.getAttribute('data-person')),
      [MAYA.id, NEWBIE.id, KIM.id],
      'the filter runs in the browser',
    );
    assert.equal(reads(m.calls, '/api/accounts'), 1, 'the filter fetches nothing');
    const d = await openDrawer(m, KIM.username);
    assert.deepEqual(m.navigated, [`/settings/accounts?id=${KIM.id}`]);
    await click(button(d, 'SAVE ACCESS').closest('section')!.querySelector('input[aria-label="APPS & DEVICES: Administrator"]') as HTMLElement);
    await click(button(d, 'SAVE ACCESS'));
    await type(d.querySelector('input[aria-label="New email address"]') as HTMLInputElement, 'kim.new@example.com');
    for (const name of ['CHANGE EMAIL', 'REMOVE SECOND STEPS', 'SIGN OUT EVERYWHERE', 'DISABLE', 'DELETE']) {
      await click(button(d, name));
      const c = document.querySelector('[aria-label="CONFIRM"]');
      if (c) await click(button(c, 'CONFIRM'));
    }
    await type(d.querySelector('input[aria-label="Temporary password"]') as HTMLInputElement, 'temporary-horse-staple');
    await click(button(d, 'RESET PASSWORD'));
    await click(button(dialog('CONFIRM'), 'CONFIRM'));
    await click(button(d, 'Close'));
    const g = await openGiveAccess(m, MAYA);
    await click(button(g, 'GIVE ACCESS'));
    await click(button(row(m, MAYA.id), 'DECLINE…'));
    await click(button(dialog('CONFIRM'), 'CONFIRM'));

    const urls = [
      ...m.calls.map((c) => c.url),
      ...m.navigated,
      ...m.goes,
      ...DrivenSocket.all.map((w) => w.url),
      ...Array.from(document.querySelectorAll('[href]')).map((a) => a.getAttribute('href') ?? ''),
    ];
    assert.ok(urls.length > 20, `${urls.length} URLs recorded`);
    const people = s.people.flatMap((p) => [p.username, p.displayName, p.email, 'kim.new@example.com']).filter(Boolean);
    for (const u of urls) {
      const plain = decodeURIComponent(u).toLowerCase();
      for (const p of people) assert.ok(!plain.includes(p.toLowerCase()), `${u} carries ${p}`);
    }
    for (const u of m.navigated) assert.match(u, /^\/settings\/accounts(\?id=[0-9a-f]+)?$/);
  });
});

// F-1020-28: the drawer follows ?id=. The recording router does not move the
// URL, so the test moves it as the browser would: a push landing, then Back,
// then Forward.
describe('F-1020-28 the drawer follows the URL', () => {
  test('browser Back closes an open drawer and Forward reopens it', async () => {
    let setQuery: (q: string) => void = () => {};
    function UrlDriven() {
      const [q, setQ] = useState('');
      setQuery = setQ;
      const params = useMemo(() => new URLSearchParams(q), [q]);
      return (
        <SearchParamsContext.Provider value={params}>
          <AccountsScreen go={() => {}} />
        </SearchParamsContext.Provider>
      );
    }
    const m = await mountWith('/settings/accounts', accountsRoute(apiState()), <UrlDriven />);
    cleanups.push(m.unmount);
    const drawer = () => document.querySelector(`[role="dialog"][aria-label="${KIM.username}"]`);
    const browserTo = async (q: string) => {
      await act(async () => setQuery(q));
      await settle();
    };

    await openDrawer(m, KIM.username);
    assert.deepEqual(m.navigated, [`/settings/accounts?id=${KIM.id}`]);
    await browserTo(`id=${KIM.id}`);
    assert.ok(drawer(), 'the push landing keeps the drawer open');
    await browserTo('');
    assert.ok(!drawer(), 'Back closes the drawer');
    await browserTo(`id=${KIM.id}`);
    assert.ok(drawer(), 'Forward reopens it');
  });
});

describe('TC-1020-06 the tab and the screen together; the IAM item is gone (C21)', () => {
  // Revised on purpose by TC-319-27 (geekdojo/geekdojo-brain#319): Profile
  // left Settings, so ACCOUNTS is the first tab.
  test('ACCOUNTS sits before CLUSTER, and /settings/accounts renders PEOPLE', async () => {
    const m = await mountWith(
      '/settings/accounts',
      accountsRoute(apiState()),
      <MeContext.Provider value={ME_ADMIN}>
        <SettingsLayout>
          <SettingsAccountsPage />
        </SettingsLayout>
      </MeContext.Provider>,
    );
    cleanups.push(m.unmount);
    const tabs = Array.from(m.container.querySelectorAll('nav[aria-label="Settings"] a'));
    assert.deepEqual(
      tabs.map((a) => [(a.textContent ?? '').trim(), a.getAttribute('href')]),
      [
        ['ACCOUNTS', '/settings/accounts'],
        ['CLUSTER', '/settings/cluster'],
        ['NODE ACCESS', '/settings/node-access'],
      ],
    );
    assert.deepEqual(
      tabs.filter((a) => a.getAttribute('aria-current') === 'page').map((a) => a.textContent?.trim()),
      ['ACCOUNTS'],
    );
    assert.ok(m.container.querySelector('#people'), 'PEOPLE renders');
    assert.ok(row(m, KIM.id));
  });

  test('the side nav has no IAM item and no disabled item, and every item is a link', async () => {
    const r = await render(
      <PathnameContext.Provider value="/settings/accounts">
        <SideNav />
      </PathnameContext.Provider>,
    );
    cleanups.push(r.unmount);
    const nav = r.container.querySelector('nav');
    assert.ok(nav);
    const items = Array.from(nav.querySelectorAll(':scope > div > *'));
    assert.ok(items.length >= 10, `${items.length} items`);
    for (const it of items) {
      assert.equal(it.tagName, 'A', `${it.getAttribute('title')} is not a link`);
      assert.ok(it.getAttribute('href'), `${it.getAttribute('title')} has no href`);
    }
    const titles = items.map((it) => it.getAttribute('title') ?? '');
    assert.ok(!titles.includes('IAM'), titles.join(', '));
    assert.ok(!titles.some((t) => /coming soon/i.test(t)));
    assert.ok(titles.includes('Settings'));
  });
});

// coalesce is the one-read-at-a-time rule behind TC-1020-34's burst bound.
describe('TC-1020-34 coalesce', () => {
  test('a call while one runs queues one more; further calls add nothing', async () => {
    const { coalesce } = await import('../components/accounts/useAccounts');
    let started = 0;
    const pending: Array<() => void> = [];
    const run = coalesce(
      () =>
        new Promise<void>((res) => {
          started++;
          pending.push(res);
        }),
    );
    run();
    run();
    run();
    run();
    assert.equal(started, 1);
    await act(async () => pending.shift()?.());
    await settle();
    assert.equal(started, 2);
    await act(async () => pending.shift()?.());
    await settle();
    assert.equal(started, 2);
  });
});
