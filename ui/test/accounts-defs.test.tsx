// The DOM must exist before react-dom loads: keep this import first.
import { button, click, json, render, settle, type, type Call, type Route } from './dom';
import assert from 'node:assert/strict';
import { existsSync } from 'node:fs';
import path from 'node:path';
import { afterEach, describe, test } from 'node:test';
import { act } from 'react';
import AccountsLayout from '../app/(authed)/settings/accounts/layout';
import SettingsAccountsPage from '../app/(authed)/settings/accounts/page';
import { AccountsScreen } from '../components/accounts/AccountsScreen';
import { ClaimsTab, NO_APPS } from '../components/accounts/ClaimsTab';
import { GROUPS_LINE, GroupsTab } from '../components/accounts/GroupsTab';
import { POLICY_INFO_ONLY, POLICY_OWN_SECOND_STEP, POLICY_PROFILE_LINK, PolicyTab } from '../components/accounts/PolicyTab';
import { ROLES_LINE, RolesTab } from '../components/accounts/RolesTab';
import { ACCOUNTS_TABS } from '../components/accounts/routes';
import { READ_FAILED } from '../components/accounts/useAccounts';
import { ApiError } from '../lib/api';
import type { Claims, RoleTable, SignInPolicy } from '../lib/accounts-defs';
import { accountsRoute, apiState, KIM, ME, mountWith, person, socket, frames, radiusDeps, RADIUS_OFF, RADIUS_ON, withRadius, type ApiState } from './accounts-harness';
import { RADIUS_DOCS_HREF } from '../components/accounts/RadiusToggle';
import { UI_ROOT } from './forbidden-list';
import { assertAbsent } from './dom-assert';

// geekdojo/geekdojo-brain#1021 (Identity 6.3, the Accounts definitions): the
// DOM halves of the test plan. Every render and click goes through
// test/dom.ts, which runs the forbidden-words DOM scan.

const cleanups: Array<() => Promise<void> | void> = [];
afterEach(async () => {
  while (cleanups.length) await cleanups.pop()?.();
});

const posts = (calls: Call[]) => calls.filter((c) => c.method === 'POST');
const bodyOf = (c: Call) => JSON.parse(c.body ?? '{}') as { kind?: string; spec?: Record<string, unknown>; value?: string; stateToken?: string };
const reads = (calls: Call[], p: string) => calls.filter((c) => c.method === 'GET' && c.url.endsWith(p)).length;
const text = () => document.body.textContent ?? '';

function dialog(label: string): HTMLElement {
  const d = document.querySelector(`[role="dialog"][aria-label="${label}"]`);
  assert.ok(d, `no dialog ${label}`);
  return d as HTMLElement;
}

function field<T extends Element>(root: ParentNode, label: string): T {
  const el = root.querySelector(`[aria-label="${label}"]`);
  assert.ok(el, `no field ${label}`);
  return el as T;
}

async function choose(select: HTMLSelectElement, value: string): Promise<void> {
  await act(async () => {
    const setter = Object.getOwnPropertyDescriptor(Object.getPrototypeOf(select), 'value')?.set;
    setter?.call(select, value);
    select.dispatchEvent(new window.Event('change', { bubbles: true }));
  });
  await settle();
}

/** The reads this issue adds, over the Accounts page's own. */
interface Defs {
  groups?: Array<{ id: string; name: string }>;
  claims?: Claims | (() => Response);
  roles?: RoleTable;
  policy?: SignInPolicy;
}

function defsRoute(s: ApiState, d: Defs): Route {
  const base = accountsRoute(s);
  return (c) => {
    if (c.method === 'GET') {
      if (c.url.endsWith('/api/accounts/groups') && d.groups) return json(200, { groups: d.groups });
      if (c.url.endsWith('/api/accounts/claims') && d.claims) return typeof d.claims === 'function' ? d.claims() : json(200, d.claims);
      if (c.url.endsWith('/api/accounts/roles') && d.roles) return json(200, d.roles);
      if (c.url.endsWith('/api/accounts/policy') && d.policy) return json(200, d.policy);
    }
    return base(c);
  };
}

const ROLES: RoleTable = {
  capabilities: [
    { name: 'view', label: 'View the cluster' },
    { name: 'ledger', label: 'Ledger books' },
  ],
  roles: [
    { name: 'admin', label: 'Admin', capabilities: ['view', 'ledger'] },
    { name: 'auditor', label: 'Auditor', capabilities: ['ledger'] },
    { name: 'viewer', label: 'Viewer', capabilities: ['view'] },
    { name: '', label: 'No role', capabilities: [] },
  ],
};

const POLICY: SignInPolicy = {
  secondStep: { requiredForAll: false, personCanRequire: true },
  password: { min: 15, max: 128, notUsername: true, notEmail: true, denyList: true },
  failedSignIns: { freeFailures: 3, minWaitSeconds: 60, maxWaitSeconds: 900, accountHoldAfter: 100 },
  newAccounts: { homeNetworkOnly: true, maxWaiting: 20 },
  sessionSeconds: 7 * 86400,
};

const BUILT_IN = [{ name: 'preferred_username' }, { name: 'name' }, { name: 'email' }, { name: 'groups' }];

const CLAIMS: Claims = {
  claims: [{ name: 'team', kind: 'list', values: [], clients: [] }],
  apps: [],
  fixed: BUILT_IN,
  held: { [KIM.id]: { team: ['red'] } },
};

const TWO_APPS: Claims = {
  claims: [{ name: 'team', kind: 'list', values: ['red', 'blue'], clients: ['app-b'] }],
  apps: [
    { clientId: 'app-a', name: 'Ledger' },
    { clientId: 'app-b', name: 'Notes' },
  ],
  fixed: [...BUILT_IN, { name: 'tier', app: 'Ledger' }],
  held: {},
};

describe('ROLES', () => {
  test('TC-1021-04: the matrix renders an invented role and capability from the api, with no UI edit', async () => {
    const r = await render(<RolesTab deps={{ getRoles: async () => ROLES }} />);
    cleanups.push(r.unmount);
    const auditor = r.container.querySelector('tr[data-role="auditor"]');
    assert.ok(auditor, 'no auditor row');
    assert.ok((auditor.textContent ?? '').includes('Auditor'), "the api's label stands in for a role the UI has no choice for");
    const ledger = r.container.querySelector('th[data-capability="ledger"]');
    assert.equal(ledger?.textContent, 'Ledger books');
    for (const role of ROLES.roles) {
      for (const cap of ROLES.capabilities) {
        const cell = r.container.querySelector(`[data-cell="${role.name}:${cap.name}"]`);
        assert.equal(cell?.getAttribute('data-has'), String(role.capabilities.includes(cap.name)), `${role.name}:${cap.name}`);
      }
    }
    assert.ok(r.container.textContent?.includes(ROLES_LINE));
    assert.match(ROLES_LINE, /apps and devices access is separate/i);
    assert.match(ROLES_LINE, /household members hold no Rasputin role/);
  });

  test("TC-1021-05 (the summary's half, F-1021-01): known roles read GIVE ACCESS's choices; Viewer sees the cluster and changes nothing", async () => {
    const r = await render(<RolesTab deps={{ getRoles: async () => ROLES }} />);
    cleanups.push(r.unmount);
    const viewer = r.container.querySelector('tr[data-role="viewer"]')?.textContent ?? '';
    assert.ok(viewer.includes('Sees the cluster, changes nothing'), viewer);
    const none = r.container.querySelector('tr[data-role=""]')?.textContent ?? '';
    assert.ok(none.includes('None') && none.includes('No access to Rasputin itself'), none);
    assert.ok(!/two steps/i.test(r.container.textContent ?? ''));
  });
});

describe('SIGN-IN POLICY', () => {
  // TC-1047-07 updates TC-1021-13 for the Enable RADIUS block below the rows.
  test('TC-1021-13 / TC-1047-07: the rows are worded from the api, with a second step optional for everyone, under the information-only notice', async () => {
    const r = await render(withRadius(<PolicyTab deps={{ getPolicy: async () => POLICY }} />, radiusDeps({ getRadius: async () => RADIUS_OFF })));
    cleanups.push(r.unmount);
    const t = r.container.textContent ?? '';
    for (const want of [
      'At least 15 characters',
      '1 to 15 minutes',
      'last 7 days',
      'Optional for everyone.',
      'Anyone can require it for their own account.',
      'Anyone on your home network can create an account. New accounts get no access until you give it.',
    ]) {
      assert.ok(t.includes(want), `missing ${want}`);
    }
    assert.ok(!/always/i.test(t), 'a role always uses a second step');
    assert.ok(!/two steps/i.test(t));
    // The notice (Bryce, 2026-12-16; TC-1047-07): its sentences and one link to Profile.
    assert.equal(
      POLICY_INFO_ONLY,
      "For information only. Rasputin sets these sign-in rules, and they can't be changed. The one setting here is Enable RADIUS, below them.",
    );
    assert.equal(POLICY_OWN_SECOND_STEP, 'You can still have your own account ask for a second step at every sign-in.');
    assert.ok(t.includes(POLICY_INFO_ONLY) && t.includes(POLICY_OWN_SECOND_STEP), 'the notice is missing');
    const links = r.container.querySelectorAll('a');
    assert.equal(links.length, 2, 'the tab holds the Profile link and the docs link');
    assert.equal(links[1].getAttribute('href'), RADIUS_DOCS_HREF);
    assert.equal(links[0].textContent, 'REQUIRE A SECOND STEP IN YOUR PROFILE →');
    assert.equal(links[0].textContent, POLICY_PROFILE_LINK);
    assert.equal(links[0].getAttribute('href'), '/profile#require-second-step');
    assertAbsent(r.container.querySelector('[data-policy="SECOND SIGN-IN STEP"] a'), 'the row has a link of its own');
    const first = r.container.querySelector('[data-policy]');
    assert.ok(first, 'no policy rows');
    const notice = Array.from(r.container.querySelectorAll('p')).find((p) => (p.textContent ?? '').includes(POLICY_INFO_ONLY));
    assert.ok(notice, 'no notice paragraph');
    for (const [name, el] of [
      ['the notice', notice],
      ['the link', links[0]],
    ] as const) {
      assert.ok(el.compareDocumentPosition(first) & Node.DOCUMENT_POSITION_FOLLOWING, `${name} is not before the rules`);
    }
    assert.ok(!/currently/i.test(t) && !/\byet\b/i.test(t), 'the tab promises an edit screen');
    const buttons = r.container.querySelectorAll('button');
    assert.equal(buttons.length, 1, 'one switch is drawn');
    assert.equal(buttons[0].getAttribute('aria-label'), 'Enable RADIUS');
    const rows = r.container.querySelectorAll('[data-policy]');
    const block = r.container.querySelector('[data-radius]');
    assert.ok(block && rows[rows.length - 1].compareDocumentPosition(block) & Node.DOCUMENT_POSITION_FOLLOWING, 'the RADIUS block is not after the rows');
    const where = (c: HTMLElement) => (c.querySelector('[data-policy="WHERE ACCOUNTS WORK"]')?.textContent ?? '');
    assert.ok(where(r.container).includes('Rasputin (by role), apps, and your private network.'), where(r.container));
    await r.unmount();
    cleanups.pop();
    const r16 = await render(<PolicyTab deps={{ getPolicy: async () => ({ ...POLICY, password: { ...POLICY.password, min: 16 } }) }} />);
    cleanups.push(r16.unmount);
    assert.ok(r16.container.textContent?.includes('At least 16 characters'));
    await r16.unmount();
    cleanups.pop();
    // TC-1047-07: while RADIUS is on, WHERE ACCOUNTS WORK names Wi-Fi and network gear.
    const on = await render(withRadius(<PolicyTab deps={{ getPolicy: async () => POLICY }} />, radiusDeps({ getRadius: async () => RADIUS_ON })));
    cleanups.push(on.unmount);
    assert.ok(
      where(on.container).includes('Rasputin (by role), apps, your private network, and Wi-Fi and network gear through RADIUS.'),
      where(on.container),
    );
  });
});

describe('GROUPS', () => {
  const G1 = { id: 'g1', name: 'Staff' };
  const G2 = { id: 'g2', name: 'Kids' };
  const ANA = person({ id: '7f3e0101', username: 'anaya', displayName: 'Anaya Bell', groupIds: ['g1'] });
  const BO = person({ id: '7f3e0102', username: 'bodhi', displayName: 'Bodhi Cole', groupIds: ['g1'] });
  const CY = person({ id: '7f3e0103', username: 'cyrus', displayName: 'Cyrus Dane', groupIds: ['g2'] });

  async function mountGroups(s: ApiState, location = '/settings/accounts/groups') {
    const m = await mountWith(location, defsRoute(s, { groups: [G1, G2] }), <GroupsTab deps={{ readGroups: async () => ({ groups: [G1, G2], apps: [] }), go: () => {} }} />);
    cleanups.push(m.unmount);
    return m;
  }

  /** The element directly after the GROUPS header row. */
  function underHeader(root: HTMLElement): Element | null {
    const label = Array.from(root.querySelectorAll('div')).find((d) => /^GROUPS/.test(d.textContent ?? '') && d.children.length === 0);
    return label?.parentElement?.nextElementSibling ?? null;
  }

  test('TC-1021-14: the list counts members, ADD GROUP sends define_group, a refusal shows inline, a frame reads again', async () => {
    let reject = false;
    const s = apiState({
      people: [ME, ANA, BO, CY],
      post: () => (reject ? json(400, { error: 'A group name is 1 to 40 letters, digits, spaces, dots, dashes or underscores.', code: 'group_name' }) : undefined),
    });
    let groupReads = 0;
    const route = defsRoute(s, {});
    const m = await mountWith(
      '/settings/accounts/groups',
      route,
      <GroupsTab
        deps={{
          readGroups: async () => {
            groupReads++;
            return { groups: [G1, G2], apps: [] };
          },
          go: () => {},
        }}
      />,
    );
    cleanups.push(m.unmount);
    assert.equal(m.container.querySelector('tr[data-group="g1"] [data-members]')?.textContent, '2');
    assert.equal(m.container.querySelector('tr[data-group="g2"] [data-members]')?.textContent, '1');
    // The GROUPS line (plan D, F-1021-18), directly under the header.
    assert.equal(underHeader(m.container)?.textContent, GROUPS_LINE);
    // The line's words are TC-1197-07's (rewritten on purpose for geekdojo/geekdojo-brain#1197).
    assert.equal(
      GROUPS_LINE,
      'A group with roles and no apps works only in Rasputin. A group with apps and no roles is sent only to those apps. A group with both does both. A new group has neither.',
    );
    assert.ok(!/\byet\b/i.test(m.container.textContent ?? ''), 'the tab says "yet"');
    await type(field<HTMLInputElement>(m.container, 'New group name'), 'family');
    await click(button(m.container, 'ADD GROUP'));
    const sent = posts(m.calls).map(bodyOf);
    assert.deepEqual(sent, [{ kind: 'accounts.define_group', spec: { name: 'family' } }]);
    assert.ok(text().includes('Follow it in Tasks'));
    reject = true;
    await click(button(m.container, 'ADD GROUP'));
    assert.ok(text().includes('A group name is 1 to 40 letters'), 'the refusal is not shown');
    const before = groupReads;
    await frames(socket('/ws/accounts'), { type: 'accounts.changed' });
    assert.ok(groupReads > before, 'a /ws/accounts frame did not read the groups again');
  });

  test('TC-1021-14: the GROUPS line shows while the groups read fails', async () => {
    const s = apiState({ people: [ME, ANA] });
    const m = await mountWith(
      '/settings/accounts/groups',
      defsRoute(s, {}),
      <GroupsTab deps={{ readGroups: () => Promise.reject(new ApiError('x → 503', 503)), go: () => {} }} />,
    );
    cleanups.push(m.unmount);
    assert.ok(m.text().includes(READ_FAILED), 'the failed read is not shown');
    assert.equal(underHeader(m.container)?.textContent, GROUPS_LINE);
    assert.ok(!/\byet\b/i.test(m.container.textContent ?? ''), 'the tab says "yet"');
  });

  test('TC-1021-24: ADD and REMOVE on your own row send the change and follow the fresh sign-in, with no refusal', async () => {
    const next = '/api/auth/signin?action=accounts.set_groups';
    for (const c of [
      { me: { ...ME, groupIds: ['g2'] }, label: `ADD ${ME.username}`, want: ['g1', 'g2'] },
      { me: { ...ME, groupIds: ['g1', 'g2'] }, label: `REMOVE ${ME.username}`, want: ['g2'] },
    ]) {
      const went: string[] = [];
      const s = apiState({ people: [c.me, CY], post: (_r, b) => (b.kind === 'accounts.set_groups' ? json(200, { next }) : undefined) });
      const m = await mountWith(
        '/settings/accounts/groups?id=g1',
        defsRoute(s, { groups: [G1, G2] }),
        <GroupsTab deps={{ readGroups: async () => ({ groups: [G1, G2], apps: [] }), go: (n) => went.push(n) }} />,
      );
      cleanups.push(m.unmount);
      const own = button(dialog('Staff'), c.label);
      assert.equal((own as HTMLButtonElement).disabled, false, `${c.label} is disabled`);
      await click(own);
      assert.deepEqual(posts(m.calls).map(bodyOf), [{ kind: 'accounts.set_groups', spec: { accountId: ME.id, groupIds: c.want } }]);
      assert.deepEqual(went, [next], 'the fresh sign-in was not followed');
      const drawer = dialog('Staff');
      assertAbsent(drawer.querySelector('[role="alert"]'), 'a refusal is shown');
      assert.ok(!(drawer.textContent ?? '').includes("This can't be done to your own account."));
      // A Hint warn is a paragraph in the warning colour, which this DOM keeps as written.
      const warned = Array.from(drawer.querySelectorAll('p')).filter((p) => ['#facc15', 'rgb(250, 204, 21)'].includes(p.style.color.toLowerCase()));
      assert.deepEqual(warned.map((p) => p.textContent), [], 'a warning is shown');
      await m.unmount();
      cleanups.pop();
    }
  });

  test('TC-1021-15: the drawer lists members by name, ADD and REMOVE send the whole set, DELETE confirms with the token', async () => {
    const s = apiState({
      people: [ME, ANA, BO, CY],
      post: (_c, b) =>
        b.kind === 'accounts.delete_group' && !b.stateToken
          ? json(409, { error: '2 people are in this group. Deleting it takes them out of it.', code: 'confirm_needed', stateToken: 'tok-1' })
          : undefined,
    });
    const m = await mountGroups(s);
    await click(button(m.container, 'Staff'));
    assert.deepEqual(m.navigated, ['/settings/accounts/groups?id=g1'], 'the URL carries only the group id');
    await m.unmount();
    cleanups.pop();
    const d = await mountGroups(s, '/settings/accounts/groups?id=g1');
    const drawer = dialog('Staff');
    const members = Array.from(drawer.querySelectorAll('tr[data-member]')).map((r) => r.textContent ?? '');
    assert.ok(members.some((t) => t.includes('Anaya Bell')) && members.some((t) => t.includes('Bodhi Cole')), members.join('|'));
    await click(button(drawer, 'ADD cyrus'));
    await click(button(dialog('Staff'), 'REMOVE anaya'));
    const sets = posts(d.calls).map(bodyOf);
    assert.deepEqual(sets, [
      { kind: 'accounts.set_groups', spec: { accountId: CY.id, groupIds: ['g1', 'g2'] } },
      { kind: 'accounts.set_groups', spec: { accountId: ANA.id, groupIds: [] } },
    ]);
    await click(button(dialog('Staff'), 'DELETE GROUP'));
    assert.ok(text().includes('2 people are in this group. Deleting it takes them out of it.'));
    await click(button(dialog('CONFIRM'), 'CONFIRM'));
    const del = posts(d.calls).map(bodyOf).filter((b) => b.kind === 'accounts.delete_group');
    assert.deepEqual(del, [
      { kind: 'accounts.delete_group', spec: { groupId: 'g1' } },
      { kind: 'accounts.delete_group', spec: { groupId: 'g1' }, stateToken: 'tok-1' },
    ]);
  });
});

describe('CLAIMS', () => {
  async function mountClaims(claims: Defs['claims'], post?: ApiState['post']) {
    const m = await mountWith('/settings/accounts/claims', defsRoute(apiState({ post }), { claims }), <ClaimsTab />);
    cleanups.push(m.unmount);
    return m;
  }

  test('TC-1021-16: custom claims have EDIT, fixed ones none, and the tab says no app can receive claims yet', async () => {
    const m = await mountClaims(CLAIMS);
    assert.ok(text().includes(NO_APPS));
    assert.ok(NO_APPS.startsWith('No app can receive claims yet'));
    assert.ok(m.container.querySelector('tr[data-claim="team"] button[aria-label="EDIT team"]'));
    for (const f of BUILT_IN) {
      const row = m.container.querySelector(`tr[data-fixed="${f.name}"]`);
      assert.ok(row, `no fixed row ${f.name}`);
      assert.equal(row.querySelectorAll('button').length, 0, `${f.name} can be edited`);
    }
  });

  test("TC-1021-16: an app's reserved name is read-only; the dialog's refusal, kinds, values and apps", async () => {
    let refuse = true;
    const m = await mountClaims(TWO_APPS, (_c, b) =>
      refuse && (b.spec as { name?: string }).name === 'groups'
        ? json(400, { error: "That claim name is reserved for the sign-in service, apps' access or Rasputin itself, so choose another.", code: 'claim_reserved' })
        : undefined,
    );
    assert.ok(!text().includes(NO_APPS));
    const tier = m.container.querySelector('tr[data-fixed="tier"]');
    assert.ok(tier && tier.querySelectorAll('button').length === 0 && (tier.textContent ?? '').includes('Ledger'));

    await click(button(m.container, 'ADD CLAIM'));
    let d = dialog('ADD CLAIM');
    await type(field<HTMLInputElement>(d, 'Claim name'), 'groups');
    await click(button(d, 'SAVE'));
    assert.ok((dialog('ADD CLAIM').textContent ?? '').includes('That claim name is reserved'), 'the refusal is not in the dialog');
    assert.ok(!(dialog('ADD CLAIM').textContent ?? '').includes('Follow it in Tasks'));
    refuse = false;

    await type(field<HTMLInputElement>(d, 'Claim name'), 'member');
    await choose(field<HTMLSelectElement>(d, 'Claim kind'), 'boolean');
    await click(button(dialog('ADD CLAIM'), 'SAVE'));
    await choose(field<HTMLSelectElement>(dialog('ADD CLAIM'), 'Claim kind'), 'list');
    await type(field<HTMLInputElement>(dialog('ADD CLAIM'), 'Allowed values'), 'red, blue');
    await click(field<HTMLInputElement>(dialog('ADD CLAIM'), 'Notes'));
    await click(button(dialog('ADD CLAIM'), 'SAVE'));
    await click(field<HTMLInputElement>(dialog('ADD CLAIM'), 'All apps'));
    await click(button(dialog('ADD CLAIM'), 'SAVE'));
    d = dialog('ADD CLAIM');
    const sent = posts(m.calls).map(bodyOf);
    assert.deepEqual(sent.slice(1), [
      { kind: 'accounts.define_claim', spec: { name: 'member', kind: 'boolean' } },
      { kind: 'accounts.define_claim', spec: { name: 'member', kind: 'list', values: ['red', 'blue'], clients: ['app-b'] } },
      { kind: 'accounts.define_claim', spec: { name: 'member', kind: 'list', values: ['red', 'blue'], clients: ['app-a', 'app-b'] } },
    ]);
  });
});

describe('the person drawer', () => {
  test("TC-1021-17: someone else's claim values with EDIT sending set_claims; your own drawer has no claim EDIT", async () => {
    const claims: Claims = { ...CLAIMS, held: { [KIM.id]: { team: ['red'] } } };
    const m = await mountWith('/settings/accounts', defsRoute(apiState(), { claims }), <AccountsScreen go={() => {}} />);
    cleanups.push(m.unmount);
    await click(button(m.container, KIM.username));
    const kim = dialog(KIM.username);
    assert.ok((kim.querySelector('[data-person-claim="team"]')?.textContent ?? '').includes('red'));
    await click(button(kim, 'EDIT team'));
    await type(field<HTMLInputElement>(dialog(KIM.username), 'Value of team'), 'blue');
    await click(button(dialog(KIM.username), 'SAVE'));
    const set = posts(m.calls).map(bodyOf);
    assert.deepEqual(set, [{ kind: 'accounts.set_claims', spec: { accountId: KIM.id }, value: '{"team":["blue"]}' }]);
    await click(button(kim, 'Close'));

    await click(button(m.container, ME.username));
    const mine = dialog(ME.username);
    assertAbsent(mine.querySelector('button[aria-label="EDIT team"]'), 'your own claim can be edited');
    assertAbsent(mine.querySelector('[data-person-claim]'));
  });
});

describe('routes', () => {
  test('TC-1021-18: every sub-tab has a page, PEOPLE still renders at /settings/accounts, and the strip is the secondary one', async () => {
    assert.deepEqual(
      ACCOUNTS_TABS.map((t) => t.label),
      ['PEOPLE', 'ROLES', 'GROUPS', 'CLAIMS', 'SIGN-IN POLICY', 'ACTIVITY', 'APPS'],
    );
    for (const t of ACCOUNTS_TABS) {
      const page = path.join(UI_ROOT, 'app', '(authed)', ...t.href.split('/').filter(Boolean), 'page.tsx');
      assert.ok(existsSync(page), `${t.href} has no page at ${page}`);
    }
    const m = await mountWith(
      '/settings/accounts',
      defsRoute(apiState(), {}),
      <AccountsLayout>
        <SettingsAccountsPage />
      </AccountsLayout>,
    );
    cleanups.push(m.unmount);
    const nav = m.container.querySelector('nav[aria-label="Accounts"]') as HTMLElement | null;
    assert.ok(nav, 'no Accounts sub-tabs');
    assert.equal(nav.style.padding, '0px 12px', 'the sub-tabs are not the secondary strip');
    assert.equal(nav.querySelector('[aria-current="page"]')?.textContent?.trim(), 'PEOPLE');
    assert.ok(m.container.querySelector(`tr[data-person="${KIM.id}"]`), 'PEOPLE did not render');
  });
});

describe('read failures', () => {
  const refusal = (sentence?: string) => () => Promise.reject(new ApiError('x → 503', 503, sentence));
  const SENT = "Rasputin can't read the accounts right now. Try again.";

  for (const sentence of [SENT, undefined]) {
    const want = sentence ?? READ_FAILED;
    test(`TC-1021-20: ROLES and SIGN-IN POLICY show ${sentence ? "the api's sentence" : 'the read-failed sentence'} and no rows`, async () => {
      const r = await render(<RolesTab deps={{ getRoles: refusal(sentence) }} />);
      cleanups.push(r.unmount);
      assert.ok(r.container.textContent?.includes(want));
      assert.equal(r.container.querySelectorAll('tr').length, 0);
      const p = await render(<PolicyTab deps={{ getPolicy: refusal(sentence) }} />);
      cleanups.push(p.unmount);
      assert.ok(p.container.textContent?.includes(want));
      assert.equal(p.container.querySelectorAll('[data-policy]').length, 0);
      // No information-only notice without the rules under it.
      const pt = p.container.textContent ?? '';
      assert.ok(!pt.includes(POLICY_INFO_ONLY) && !pt.includes(POLICY_OWN_SECOND_STEP), 'the notice shows with no rules');
      assert.equal(p.container.querySelectorAll('a').length, 0);
    });

    test(`TC-1021-20: CLAIMS shows ${sentence ? "the api's sentence" : 'the read-failed sentence'} and no rows`, async () => {
      const m = await mountWith(
        '/settings/accounts/claims',
        defsRoute(apiState(), { claims: () => (sentence ? json(503, { error: sentence, code: 'accounts_unavailable' }) : json(503)) }),
        <ClaimsTab />,
      );
      cleanups.push(m.unmount);
      assert.ok(m.text().includes(want));
      assert.equal(m.container.querySelectorAll('tr').length, 0);
      assert.ok(reads(m.calls, '/api/accounts/claims') >= 1);
    });
  }
});
