// The DOM must exist before react-dom loads: keep this import first.
import { button, click, json, settle, stubFetch, type Call, type Route } from './dom';
import assert from 'node:assert/strict';
import { afterEach, describe, test } from 'node:test';
import { AccountsScreen } from '../components/accounts/AccountsScreen';
import { giveAccessChanges } from '../components/accounts/GiveAccessDialog';
import { NO_GROUP_APPS, TAKES_ROLE_NOTE } from '../components/accounts/GroupDrawer';
import { GROUPS_LINE, GroupsTab } from '../components/accounts/GroupsTab';
import { accessChanges } from '../components/accounts/PersonDrawer';
import { ROLES_LINE, RolesTab } from '../components/accounts/RolesTab';
import {
  changeSentences,
  groupsGiveLine,
  heldRoles,
  LAST_ADMIN,
  leavesNoAdmin,
  ownRolesAfter,
  REMOVED_ROLE,
  roleChanges,
  rolesWords,
} from '../components/accounts/roleSets';
import { READ_FAILED } from '../components/accounts/useAccounts';
import { namerOf } from '../components/accounts/useRoles';
import { BUILT_IN_ROLES } from './roles-fixtures';
import { ApiError } from '../lib/api';
import { readGroups, type Group, type GroupApp, type GroupsRead, type PersonRow } from '../lib/accounts';
import { accountsRoute, apiState, frames, ME, mountWith, person, reopen, socket, type ApiState } from './accounts-harness';

// Roles on groups 4 (geekdojo/geekdojo-brain#1197): GROUPS, the group and
// person drawers, PEOPLE, GIVE ACCESS and ROLES show the roles that come from
// groups. Every render and click goes through test/dom.ts, which runs the
// forbidden-words DOM scan. No assertion here compares a DOM node itself: a
// failing one would make the test reporter print the whole document.

const cleanups: Array<() => Promise<void> | void> = [];
afterEach(async () => {
  while (cleanups.length) await cleanups.pop()?.();
});

const posts = (calls: Call[]) => calls.filter((c) => c.method === 'POST');
const bodyOf = (c: Call) => JSON.parse(c.body ?? '{}') as Record<string, unknown>;
const reads = (calls: Call[], p: string) => calls.filter((c) => c.method === 'GET' && c.url.endsWith(p)).length;
const confirms = () => document.querySelectorAll('[role="dialog"][aria-label="CONFIRM"]').length;
/** The CONFIRM dialog's message: its paragraph, without the title and buttons. */
const confirmText = () => (document.querySelector('[role="dialog"][aria-label="CONFIRM"] p')?.textContent ?? '').trim();

function dialog(label: string): HTMLElement {
  const d = document.querySelector(`[role="dialog"][aria-label="${label}"]`);
  assert.ok(d, `no dialog ${label}`);
  return d as HTMLElement;
}

function box(root: ParentNode, label: string): HTMLInputElement {
  const b = root.querySelector(`input[type="checkbox"][aria-label="${label}"]`);
  assert.ok(b, `no checkbox ${label}`);
  return b as HTMLInputElement;
}

const hasBox = (root: ParentNode, label: string) => root.querySelector(`input[type="checkbox"][aria-label="${label}"]`) !== null;

function radio(root: ParentNode, label: string): HTMLInputElement {
  const r = root.querySelector(`input[type="radio"][aria-label="${label}"]`);
  assert.ok(r, `no radio ${label}`);
  return r as HTMLInputElement;
}

const hasButton = (root: ParentNode, name: string) => {
  try {
    button(root, name);
    return true;
  } catch {
    return false;
  }
};

const confirmNeeded = (sentence: string, token = 'tok-1') => json(409, { error: sentence, code: 'confirm_needed', stateToken: token });

// ---------------------------------------------------------------------------
// The pure functions (TC-1197-01 to 06).

const P = (over: Partial<PersonRow> & { id: string; username: string }) => person(over);
/** The built-in table's names and order (geekdojo/geekdojo-brain#1290). */
const N = namerOf(BUILT_IN_ROLES);

describe('TC-1197-01 heldRoles', () => {
  test('the union of the own role and the groups, each once; an unknown group adds nothing', () => {
    const rolesByGroup = new Map([
      ['g1', ['operator', 'viewer']],
      ['g2', ['admin']],
    ]);
    assert.deepEqual(heldRoles(['operator'], ['g1', 'g2', 'g3'], rolesByGroup), ['admin', 'operator', 'viewer']);
    assert.deepEqual(heldRoles([], [], rolesByGroup), []);
    assert.deepEqual(heldRoles([], null, rolesByGroup), []);
    assert.deepEqual(heldRoles(['viewer'], ['g3'], rolesByGroup), ['viewer']);
    assert.deepEqual(heldRoles(['viewer', 'r-help'], [], rolesByGroup), ['r-help', 'viewer']);
  });
});

describe('TC-1197-02 rolesWords', () => {
  test("No role, the role table's order and names, a role a whole table lacks as Removed role, an unread table's ids as themselves", () => {
    assert.equal(rolesWords([], N), 'No role');
    assert.equal(rolesWords(['viewer', 'admin'], N), 'Administrator and Viewer');
    assert.equal(rolesWords(['r-gone', 'viewer'], N), `Viewer and ${REMOVED_ROLE}`);
    assert.equal(rolesWords(['viewer', 'operator'], namerOf(null)), 'operator and viewer');
  });
});

describe('TC-1197-03 roleChanges', () => {
  const maya = P({ id: 'm', username: 'maya', displayName: 'Maya Ross', ownRole: 'operator', groupIds: ['g1'] });
  const anaya = P({ id: 'a', username: 'anaya', ownRole: 'viewer', groupIds: ['g1'] });
  const kim = P({ id: 'k', username: 'kim', ownRole: 'admin', groupIds: ['g1'] });

  test("a group's new roles: only the people whose set moves, before and after", () => {
    const got = roleChanges([maya, anaya, kim], new Map([['g1', []]]), { kind: 'roles', groupId: 'g1', roles: ['operator'] });
    assert.deepEqual(
      got.map((c) => ({ id: c.person.id, before: c.before, after: c.after })),
      [
        { id: 'a', before: ['viewer'], after: ['operator', 'viewer'] },
        { id: 'k', before: ['admin'], after: ['admin', 'operator'] },
      ],
    );
  });

  test('removing a member: that member, from the group roles to none', () => {
    const m = { ...maya, ownRole: '', ownRoles: [] };
    const got = roleChanges([m, kim], new Map([['g1', ['operator']]]), { kind: 'remove', groupId: 'g1', personId: 'm' });
    assert.deepEqual(
      got.map((c) => ({ id: c.person.id, before: c.before, after: c.after })),
      [{ id: 'm', before: ['operator'], after: [] }],
    );
  });

  test('deleting the group: each member whose set shrinks', () => {
    const m = { ...maya, ownRole: '', ownRoles: [] };
    const got = roleChanges([m, anaya, kim], new Map([['g1', ['operator']]]), { kind: 'delete', groupId: 'g1' });
    assert.deepEqual(
      got.map((c) => ({ id: c.person.id, before: c.before, after: c.after })),
      [
        { id: 'm', before: ['operator'], after: [] },
        { id: 'a', before: ['operator', 'viewer'], after: ['viewer'] },
        { id: 'k', before: ['admin', 'operator'], after: ['admin'] },
      ],
    );
  });
});

describe('TC-1197-04 changeSentences', () => {
  test('one sentence each, by display name, else sign-in name', () => {
    const maya = P({ id: 'm', username: 'maya', displayName: 'Maya Ross' });
    const kim = P({ id: 'k', username: 'kim' });
    assert.deepEqual(
      changeSentences(
        [
          { person: maya, before: ['operator'], after: [] },
          { person: kim, before: ['viewer'], after: ['operator', 'viewer'] },
        ],
        N,
      ),
      ['Maya Ross: Operator → No role.', 'kim: Viewer → Operator and Viewer.'],
    );
  });
});

describe('TC-1197-05 groupsGiveLine', () => {
  test("names each role and its groups, in the role table's order; none for no roleFrom", () => {
    assert.equal(groupsGiveLine({ operator: ['Household admins'] }, N), 'Their groups give them Operator (from Household admins).');
    assert.equal(
      groupsGiveLine({ viewer: ['Kids', 'Staff'], admin: ['Household admins'] }, N),
      'Their groups give them Administrator (from Household admins) and Viewer (from Kids and Staff).',
    );
    assert.equal(groupsGiveLine({}, N), null);
    assert.equal(groupsGiveLine(undefined, N), null);
  });
});

describe('TC-1197-06 leavesNoAdmin and ownRolesAfter', () => {
  const A = P({ id: 'A', username: 'a', ownRole: 'admin', effectiveRoles: ['admin'] });
  const B = P({ id: 'B', username: 'b', ownRole: '', effectiveRoles: ['admin'], roleFrom: { admin: ['G'] } });

  test('the only administrator taking another own role set leaves none; keeping admin does not', () => {
    assert.equal(leavesNoAdmin([A], new Map([['A', ownRolesAfter(A, ['operator'])]])), true);
    assert.equal(leavesNoAdmin([A], new Map([['A', ownRolesAfter(A, ['admin'])]])), false);
  });

  test('admin from a group stays with any own role', () => {
    const A2 = { ...A, roleFrom: { admin: ['G'] } };
    assert.deepEqual(ownRolesAfter(A2, ['operator']), ['admin', 'operator']);
    assert.equal(leavesNoAdmin([A2], new Map([['A', ownRolesAfter(A2, ['operator'])]])), false);
  });

  test('another enabled administrator, through a group, keeps one; disabled, does not', () => {
    assert.equal(leavesNoAdmin([A, B], new Map([['A', ownRolesAfter(A, ['operator'])]])), false);
    assert.equal(leavesNoAdmin([A, { ...B, enabled: false }], new Map([['A', ownRolesAfter(A, ['operator'])]])), true);
  });

  test('a person in the map is read from it; one not in it from effectiveRoles', () => {
    assert.equal(
      leavesNoAdmin(
        [A, B],
        new Map([
          ['A', ['operator']],
          ['B', []],
        ]),
      ),
      true,
    );
    assert.equal(leavesNoAdmin([A, B], new Map([['A', ['operator']]])), false);
  });
});

// ---------------------------------------------------------------------------
// GROUPS and the group drawer (TC-1197-07 to 14, 26).

const MEALIE: GroupApp = { clientId: 'app-a', name: 'Mealie', shape: 'groups' };
const CONSOLE: GroupApp = { clientId: 'rasputin-console', name: 'Rasputin', shape: 'role' };

async function mountGroups(s: ApiState, groups: Group[], apps: GroupApp[], opts: { location?: string; go?: (n: string) => void } = {}) {
  const m = await mountWith(
    opts.location ?? '/settings/accounts/groups?id=g1',
    accountsRoute(s),
    <GroupsTab deps={{ readGroups: async () => ({ groups, apps }), go: opts.go ?? (() => {}) }} />,
  );
  cleanups.push(m.unmount);
  return m;
}

/** The element directly after the GROUPS header row. */
function underHeader(root: HTMLElement): Element | null {
  const label = Array.from(root.querySelectorAll('div')).find((d) => /^GROUPS/.test(d.textContent ?? '') && d.children.length === 0);
  return label?.parentElement?.nextElementSibling ?? null;
}

describe('TC-1197-07 the GROUPS table and line', () => {
  test('GROUP, ROLES, APPS, MEMBERS; roles in words or —; apps by name or None; the line under the header', async () => {
    const people = [ME, P({ id: 'p1', username: 'ann', groupIds: ['g1'] }), P({ id: 'p2', username: 'bo', groupIds: ['g1'] })];
    const m = await mountGroups(
      apiState({ people }),
      [
        { id: 'g1', name: 'Staff', roles: ['viewer', 'operator'], clients: ['app-a'] },
        { id: 'g2', name: 'Kids' },
      ],
      [MEALIE],
      { location: '/settings/accounts/groups' },
    );
    const heads = Array.from(m.container.querySelectorAll('thead th')).map((th) => (th.textContent ?? '').trim());
    assert.deepEqual(heads, ['GROUP', 'ROLES', 'APPS', 'MEMBERS']);
    const cells = (id: string) =>
      ['[data-roles]', '[data-apps]', '[data-members]'].map((q) => (m.container.querySelector(`tr[data-group="${id}"] ${q}`)?.textContent ?? '').trim());
    assert.deepEqual(cells('g1'), ['Operator and Viewer', 'Mealie', '2']);
    assert.deepEqual(cells('g2'), ['—', 'None', '0']);
    assert.equal(underHeader(m.container)?.textContent, GROUPS_LINE);
    assert.equal(
      GROUPS_LINE,
      'A group with roles and no apps works only in Rasputin. A group with apps and no roles is sent only to those apps. A group with both does both. A new group has neither.',
    );
  });
});

describe('TC-1197-08 readGroups and a failed groups read', () => {
  test('null lists read as none, and so does a group with no roles or clients', async () => {
    let answer: unknown = { groups: null, apps: null };
    const f = stubFetch((c) => (c.url.endsWith('/api/accounts/groups') ? json(200, answer) : undefined));
    cleanups.push(f.restore);
    assert.deepEqual(await readGroups(), { groups: [], apps: [] });
    answer = { groups: [{ id: 'g1', name: 'Staff' }], apps: [MEALIE] };
    assert.deepEqual(await readGroups(), { groups: [{ id: 'g1', name: 'Staff', roles: [], clients: [] }], apps: [MEALIE] });
  });

  for (const c of [
    { name: "the api's sentence", body: { error: 'Rasputin can’t read the accounts right now. Try again.' }, want: 'Rasputin can’t read the accounts right now. Try again.' },
    { name: 'READ_FAILED', body: {}, want: READ_FAILED },
  ]) {
    test(`a 503 shows ${c.name}, no rows, and the GROUPS line`, async () => {
      const s = apiState({ refuse: (call) => (call.url.endsWith('/api/accounts/groups') ? json(503, c.body) : undefined) });
      const m = await mountWith('/settings/accounts/groups', accountsRoute(s), <GroupsTab deps={{ readGroups, go: () => {} }} />);
      cleanups.push(m.unmount);
      assert.ok(m.text().includes(c.want), m.text());
      assert.equal(m.container.querySelectorAll('tr[data-group]').length, 0);
      assert.equal(underHeader(m.container)?.textContent, GROUPS_LINE);
    });
  }
});

describe('TC-1197-09 the group drawer ROLES', () => {
  test("a box per role in the table with its description, no None; SAVE ROLES sends the whole set, sorted, and [] to clear", async () => {
    const m = await mountGroups(apiState({ people: [ME] }), [{ id: 'g1', name: 'Staff', roles: ['operator'] }], []);
    const d = dialog('Staff');
    assert.equal(hasBox(d, 'Role None'), false);
    const notes: Record<string, string> = {
      Viewer: 'Sees the cluster, changes nothing',
      Operator: 'Deploys and updates catalog apps, sets their secrets and runs system updates; sees the rest.',
      Administrator: 'Changes anything, including accounts.',
    };
    for (const [label, note] of Object.entries(notes)) {
      assert.ok((box(d, `Role ${label}`).closest('label')?.textContent ?? '').includes(note), label);
    }
    assert.deepEqual(
      ['Viewer', 'Operator', 'Administrator'].map((r) => box(d, `Role ${r}`).checked),
      [false, true, false],
    );
    await click(box(d, 'Role Administrator'));
    await click(button(d, 'SAVE ROLES'));
    assert.deepEqual(posts(m.calls).map(bodyOf), [{ kind: 'accounts.set_group_role', spec: { groupId: 'g1', roles: ['admin', 'operator'] } }]);
    await click(box(dialog('Staff'), 'Role Administrator'));
    await click(box(dialog('Staff'), 'Role Operator'));
    await click(button(dialog('Staff'), 'SAVE ROLES'));
    assert.deepEqual(bodyOf(posts(m.calls)[1]), { kind: 'accounts.set_group_role', spec: { groupId: 'g1', roles: [] } });
  });
});

// TC-1197-10 to 13's people: the signed-in administrator is not in g1.
const ANAYA = P({ id: 'p-anaya', username: 'anaya', displayName: 'Anaya Bell', ownRole: 'viewer', groupIds: ['g1'] });
const MAYA_OP = P({ id: 'p-maya', username: 'maya', displayName: 'Maya Ross', ownRole: 'operator', groupIds: ['g1'] });
const MAYA = P({ id: 'p-maya', username: 'maya', displayName: 'Maya Ross', groupIds: ['g1', 'g2'], effectiveRoles: ['operator'] });
const KIM = P({ id: 'p-kim', username: 'kim', displayName: 'Kim Lee', ownRole: 'operator', groupIds: ['g1'] });

describe('TC-1197-10 the ROLES confirmation', () => {
  test('lists only whose set changes; CANCEL posts nothing; CONFIRM posts once', async () => {
    const m = await mountGroups(apiState({ people: [ME, ANAYA, MAYA_OP] }), [{ id: 'g1', name: 'Staff', roles: [] }], []);
    await click(box(dialog('Staff'), 'Role Operator'));
    await click(button(dialog('Staff'), 'SAVE ROLES'));
    assert.equal(confirms(), 1);
    assert.equal(confirmText().includes('Anaya Bell: Viewer → Operator and Viewer.'), true, confirmText());
    assert.equal(confirmText().includes('Maya Ross'), false, confirmText());
    assert.equal(posts(m.calls).length, 0);
    await click(button(dialog('CONFIRM'), 'CANCEL'));
    assert.equal(confirms(), 0);
    assert.equal(posts(m.calls).length, 0);
    await click(button(dialog('Staff'), 'SAVE ROLES'));
    await click(button(dialog('CONFIRM'), 'CONFIRM'));
    assert.deepEqual(posts(m.calls).map(bodyOf), [{ kind: 'accounts.set_group_role', spec: { groupId: 'g1', roles: ['operator'] } }]);
  });

  test('a group with no members posts at once, with no dialog', async () => {
    const m = await mountGroups(apiState({ people: [ME] }), [{ id: 'g1', name: 'Staff', roles: [] }], []);
    await click(box(dialog('Staff'), 'Role Operator'));
    await click(button(dialog('Staff'), 'SAVE ROLES'));
    assert.equal(confirms(), 0);
    assert.equal(posts(m.calls).length, 1);
  });
});

describe('TC-1197-11 the answers after a confirmed change', () => {
  async function confirmed(post: ApiState['post'], go?: (n: string) => void) {
    const m = await mountGroups(apiState({ people: [ME, ANAYA], post }), [{ id: 'g1', name: 'Staff', roles: [] }], [], { go });
    await click(box(dialog('Staff'), 'Role Operator'));
    await click(button(dialog('Staff'), 'SAVE ROLES'));
    await click(button(dialog('CONFIRM'), 'CONFIRM'));
    return m;
  }

  test('200 {next} goes to the fresh sign-in', async () => {
    const went: string[] = [];
    await confirmed(() => json(200, { next: '/x' }), (n) => went.push(n));
    assert.deepEqual(went, ['/x']);
  });

  test("403 shows the api's sentence inline", async () => {
    const sentence = 'You can’t give this group that role.';
    await confirmed(() => json(403, { error: sentence, code: 'refused' }));
    assert.ok((dialog('Staff').textContent ?? '').includes(sentence));
  });

  test('202 shows Follow it in Tasks and follows the Job', async () => {
    const m = await confirmed(() => json(202, { job: 'jg' }));
    assert.ok((dialog('Staff').textContent ?? '').includes('Follow it in Tasks →'));
    const before = reads(m.calls, '/api/accounts');
    await frames(socket('/ws/jobs'), { type: 'succeeded', jobId: 'jg', ts: '' });
    assert.equal(reads(m.calls, '/api/accounts'), before + 1, 'the followed Job did not read the people again');
  });
});

describe('TC-1197-12 the REMOVE confirmation', () => {
  test('a member who loses a role is confirmed first; one whose set is unchanged is posted at once', async () => {
    const m = await mountGroups(apiState({ people: [ME, MAYA, KIM] }), [{ id: 'g1', name: 'Staff', roles: ['operator'] }, { id: 'g2', name: 'Kids' }], []);
    await click(button(dialog('Staff'), 'REMOVE maya'));
    assert.equal(confirms(), 1);
    assert.equal(confirmText().includes('Maya Ross: Operator → No role.'), true, confirmText());
    assert.equal(posts(m.calls).length, 0);
    await click(button(dialog('CONFIRM'), 'CONFIRM'));
    assert.deepEqual(posts(m.calls).map(bodyOf), [{ kind: 'accounts.set_groups', spec: { accountId: MAYA.id, groupIds: ['g2'] } }]);
    await click(button(dialog('Staff'), 'REMOVE kim'));
    assert.equal(confirms(), 0);
    assert.deepEqual(bodyOf(posts(m.calls)[1]), { kind: 'accounts.set_groups', spec: { accountId: KIM.id, groupIds: [] } });
  });
});

describe('TC-1197-13 DELETE GROUP', () => {
  const sentence = '2 people are in this group. Deleting it takes them out of it.';
  const post: ApiState['post'] = (_c, b) => (b.kind === 'accounts.delete_group' && !b.stateToken ? confirmNeeded(sentence) : undefined);

  test("one dialog: the api's sentence, then whose roles change; CONFIRM resends with the token", async () => {
    const m = await mountGroups(apiState({ people: [ME, MAYA, KIM], post }), [{ id: 'g1', name: 'Staff', roles: ['operator'] }], []);
    await click(button(dialog('Staff'), 'DELETE GROUP'));
    assert.equal(confirms(), 1);
    assert.equal(confirmText(), `${sentence} Maya Ross: Operator → No role.`);
    await click(button(dialog('CONFIRM'), 'CONFIRM'));
    assert.deepEqual(posts(m.calls).map(bodyOf), [
      { kind: 'accounts.delete_group', spec: { groupId: 'g1' } },
      { kind: 'accounts.delete_group', spec: { groupId: 'g1' }, stateToken: 'tok-1' },
    ]);
  });

  test("a group with members and no roles: the api's sentence alone", async () => {
    await mountGroups(apiState({ people: [ME, MAYA, KIM], post }), [{ id: 'g1', name: 'Staff', roles: [] }], []);
    await click(button(dialog('Staff'), 'DELETE GROUP'));
    assert.equal(confirms(), 1);
    assert.equal(confirmText(), sentence);
  });
});

describe('TC-1197-14 the group drawer APPS', () => {
  const privileged = 'Mealie would receive this group, which holds a privileged role.';
  const takesRole = 'Rasputin gets access from a role, not from group names, so it can’t be chosen for a group. Nothing was changed.';

  test('a box per groups-shaped app, a role-shaped app as text; SAVE APPS sends the whole list; 409 confirms; 400 shows inline', async () => {
    let answer: 'confirm' | 'refuse' = 'confirm';
    const post: ApiState['post'] = (_c, b) => {
      if (b.kind !== 'accounts.set_group_apps' || b.stateToken) return undefined;
      return answer === 'confirm' ? confirmNeeded(privileged, 'tok-apps') : json(400, { error: takesRole, code: 'group_app_takes_role' });
    };
    const m = await mountGroups(apiState({ people: [ME], post }), [{ id: 'g1', name: 'Staff', clients: ['app-a'] }], [MEALIE, CONSOLE]);
    const d = dialog('Staff');
    assert.equal(box(d, 'App Mealie').checked, true);
    assert.equal(hasBox(d, 'App Rasputin'), false);
    const roleApp = d.querySelector('[data-role-app="rasputin-console"]')?.textContent ?? '';
    assert.ok(roleApp.includes('Rasputin') && roleApp.includes(TAKES_ROLE_NOTE), roleApp);
    assert.equal(TAKES_ROLE_NOTE, 'Gets access from its role, not from group names.');
    await click(box(d, 'App Mealie'));
    await click(button(dialog('Staff'), 'SAVE APPS'));
    assert.deepEqual(bodyOf(posts(m.calls)[0]), { kind: 'accounts.set_group_apps', spec: { groupId: 'g1', clients: [] } });
    assert.equal(confirmText().includes(privileged), true, confirmText());
    await click(button(dialog('CONFIRM'), 'CONFIRM'));
    assert.deepEqual(bodyOf(posts(m.calls)[1]), { kind: 'accounts.set_group_apps', spec: { groupId: 'g1', clients: [] }, stateToken: 'tok-apps' });
    answer = 'refuse';
    await click(button(dialog('Staff'), 'SAVE APPS'));
    assert.ok((dialog('Staff').textContent ?? '').includes(takesRole));
  });

  test('only role-shaped apps: "No app can receive groups." and no SAVE APPS', async () => {
    await mountGroups(apiState({ people: [ME] }), [{ id: 'g1', name: 'Staff' }], [CONSOLE]);
    const d = dialog('Staff');
    assert.ok((d.textContent ?? '').includes(NO_GROUP_APPS));
    assert.equal(NO_GROUP_APPS, 'No app can receive groups.');
    assert.equal(hasButton(d, 'SAVE APPS'), false);
  });
});

describe('TC-1197-26 the group drawer refuses leaving no administrator', () => {
  // A, signed in, holds admin only through g1; B (own admin) is turned off.
  const A = P({ id: ME.id, username: 'avery', displayName: 'A', groupIds: ['g1'], effectiveRoles: ['admin'], roleFrom: { admin: ['Staff'] } });
  const B = P({ id: 'p-b', username: 'bea', ownRole: 'admin', enabled: false });
  const C = P({ id: 'p-c', username: 'cal', ownRole: 'admin' });
  const G1: Group = { id: 'g1', name: 'Staff', roles: ['admin'] };
  const sentence = '1 person is in this group. Deleting it takes them out of it.';
  const post: ApiState['post'] = (_c, b) => (b.kind === 'accounts.delete_group' && !b.stateToken ? confirmNeeded(sentence) : undefined);
  const refusedShown = () => (dialog('Staff').textContent ?? '').includes(LAST_ADMIN);

  test('clearing Administrator, REMOVE A and DELETE GROUP each show the sentence, open no dialog and post nothing', async () => {
    assert.equal(LAST_ADMIN, 'This would leave nobody with the Administrator role. Give it to someone else first.');
    const steps: Array<[string, () => Promise<void>]> = [
      [
        '(a)',
        async () => {
          await click(box(dialog('Staff'), 'Role Administrator'));
          await click(button(dialog('Staff'), 'SAVE ROLES'));
        },
      ],
      ['(b)', () => click(button(dialog('Staff'), 'REMOVE avery'))],
      ['(c)', () => click(button(dialog('Staff'), 'DELETE GROUP'))],
    ];
    for (const [name, step] of steps) {
      const m = await mountGroups(apiState({ people: [A, B], post }), [G1], []);
      assert.equal(refusedShown(), false, `${name} before`);
      await step();
      assert.equal(refusedShown(), true, name);
      assert.equal(confirms(), 0, name);
      assert.equal(posts(m.calls).length, 0, name);
      await m.unmount();
      cleanups.pop();
    }
  });

  test('with a second enabled administrator, each confirms as usual', async () => {
    const m = await mountGroups(apiState({ people: [A, B, C], post }), [G1], []);
    await click(box(dialog('Staff'), 'Role Administrator'));
    await click(button(dialog('Staff'), 'SAVE ROLES'));
    assert.equal(confirmText().includes('A: Administrator → No role.'), true, `(a) ${confirmText()}`);
    await click(button(dialog('CONFIRM'), 'CANCEL'));
    await click(button(dialog('Staff'), 'REMOVE avery'));
    assert.equal(confirmText().includes('A: Administrator → No role.'), true, `(b) ${confirmText()}`);
    await click(button(dialog('CONFIRM'), 'CANCEL'));
    assert.equal(posts(m.calls).length, 0);
    await click(button(dialog('Staff'), 'DELETE GROUP'));
    assert.deepEqual(posts(m.calls).map(bodyOf), [{ kind: 'accounts.delete_group', spec: { groupId: 'g1' } }]);
    assert.equal(confirmText(), `${sentence} A: Administrator → No role.`);
    assert.equal(refusedShown(), false);
  });
});

// ---------------------------------------------------------------------------
// The person drawer, PEOPLE and the groups read (TC-1197-15 to 18, 20, 21, 27).

async function mountScreen(s: ApiState, read: () => Promise<GroupsRead> = async () => s.groups ?? { groups: [], apps: [] }) {
  const m = await mountWith('/settings/accounts', accountsRoute(s), <AccountsScreen go={() => {}} deps={{ readGroups: read }} />);
  cleanups.push(m.unmount);
  return m;
}

async function openDrawer(m: { container: HTMLElement }, username: string): Promise<HTMLElement> {
  await click(button(m.container, username));
  return dialog(username);
}

const groupsOf = (d: HTMLElement) => d.querySelector('[data-person-groups]')?.textContent ?? '';
const fromLine = (d: HTMLElement) => d.querySelector('[data-role-from]')?.textContent ?? null;

describe('TC-1197-15 the person drawer GROUPS', () => {
  const READ: GroupsRead = {
    groups: [
      { id: 'g1', name: 'Household admins', roles: ['operator'] },
      { id: 'g2', name: 'Kids', roles: [] },
    ],
    apps: [],
  };
  const maya = P({ id: 'p-maya', username: 'maya', groupIds: ['g1', 'g2'], effectiveRoles: ['operator'], roleFrom: { operator: ['Household admins'] } });

  test("lists each group with its roles; none reads Not in any group.", async () => {
    const m = await mountScreen(apiState({ people: [ME, maya], groups: READ }));
    const rows = Array.from((await openDrawer(m, 'maya')).querySelectorAll('tr[data-person-group]')).map((r) =>
      Array.from(r.querySelectorAll('td')).map((td) => td.textContent),
    );
    assert.deepEqual(rows, [
      ['Household admins', 'Operator'],
      ['Kids', 'No role'],
    ]);
    await m.unmount();
    cleanups.pop();
    const own = await openDrawer(await mountScreen(apiState({ people: [ME, maya], groups: READ })), ME.username);
    assert.ok(groupsOf(own).includes('Not in any group.'), groupsOf(own));
  });

  test("a failed groups read shows its sentence, and the line still comes from roleFrom", async () => {
    const sentence = 'Rasputin can’t read the accounts right now. Try again.';
    const m = await mountScreen(apiState({ people: [ME, maya] }), () => Promise.reject(new ApiError('x → 503', 503, sentence)));
    const d = await openDrawer(m, 'maya');
    assert.ok(groupsOf(d).includes(sentence), groupsOf(d));
    assert.equal(fromLine(d), 'Their groups give them Operator (from Household admins).');
  });
});

describe('TC-1197-16 the "Their groups give them…" line', () => {
  test("under the role row, still there after the own role is cleared; two roles in the table's order; none without roleFrom", async () => {
    const p1 = P({ id: 'p1', username: 'vera', ownRole: 'viewer', roleFrom: { operator: ['Household admins'] }, effectiveRoles: ['operator', 'viewer'] });
    const p2 = P({ id: 'p2', username: 'wes', roleFrom: { admin: ['Household admins'], viewer: ['Kids'] }, effectiveRoles: ['admin', 'viewer'] });
    const fresh = async (username: string) => {
      while (cleanups.length) await cleanups.pop()?.();
      return openDrawer(await mountScreen(apiState({ people: [ME, p1, p2] })), username);
    };
    let d = await fresh('vera');
    assert.equal(fromLine(d), 'Their groups give them Operator (from Household admins).');
    const roleRow = box(d, 'Role Viewer').closest('fieldset');
    assert.equal(roleRow?.nextElementSibling?.hasAttribute('data-role-from'), true, 'the line is not directly under the role row');
    await click(box(d, 'Role Viewer'));
    assert.equal(fromLine(dialog('vera')), 'Their groups give them Operator (from Household admins).');
    d = await fresh('wes');
    assert.equal(fromLine(d), 'Their groups give them Administrator (from Household admins) and Viewer (from Kids).');
    d = await fresh(ME.username);
    assert.equal(fromLine(d), null);
    assert.ok(!(d.textContent ?? '').includes('Their groups give them'));
  });
});

const OTHER_ADMIN = P({ id: 'p-oa', username: 'otto', ownRole: 'admin' });

// TC-1290-14 supersedes TC-1197-17's open radios: one's own roles can be cleared, not ticked.
describe('TC-1197-17 your own role can be cleared (superseded in part by TC-1290-14)', () => {
  test('Administrator is ticked and can be cleared; with another administrator, the remaining set [] is sent', async () => {
    const m = await mountScreen(apiState({ people: [ME, OTHER_ADMIN] }));
    const d = await openDrawer(m, ME.username);
    assert.equal(box(d, 'Role Administrator').checked, true);
    assert.equal(box(d, 'Role Administrator').disabled, false);
    assert.ok(!(d.textContent ?? '').includes("You can't change your own role."));
    await click(box(d, 'Role Administrator'));
    await click(button(dialog(ME.username), 'SAVE ACCESS'));
    assert.deepEqual(bodyOf(posts(m.calls)[0]), { changes: [{ kind: 'accounts.set_roles', spec: { accountId: ME.id, roles: [] } }] });
  });
});

describe('TC-1197-18 the person drawer refuses leaving no administrator', () => {
  const shown = (d: HTMLElement) => (d.textContent ?? '').includes(LAST_ADMIN);

  test('the only administrator clearing Administrator: the sentence, SAVE ACCESS off, nothing sent; ticking it again clears it', async () => {
    const m = await mountScreen(apiState({ people: [ME, P({ id: 'p-k', username: 'kay' })] }));
    const d = await openDrawer(m, ME.username);
    await click(box(d, 'Role Administrator'));
    assert.equal(shown(dialog(ME.username)), true);
    assert.equal(button(dialog(ME.username), 'SAVE ACCESS').disabled, true);
    await click(button(dialog(ME.username), 'SAVE ACCESS'));
    assert.equal(posts(m.calls).length, 0);
    await click(box(dialog(ME.username), 'Role Administrator'));
    assert.equal(shown(dialog(ME.username)), false);
  });

  for (const c of [
    { name: 'another enabled administrator', people: [ME, OTHER_ADMIN], show: false },
    { name: 'an administrator only through a group', people: [ME, P({ id: 'p-g', username: 'gus', effectiveRoles: ['admin'], roleFrom: { admin: ['G'] } })], show: false },
    { name: "the person's own groups give admin", people: [{ ...ME, effectiveRoles: ['admin'], roleFrom: { admin: ['G'] } }], show: false },
    { name: 'the only other administrator is turned off', people: [ME, { ...OTHER_ADMIN, enabled: false }], show: true },
  ]) {
    test(`${c.name}: the sentence ${c.show ? 'shows' : 'is absent'}`, async () => {
      const m = await mountScreen(apiState({ people: c.people }));
      const d = await openDrawer(m, ME.username);
      await click(box(d, 'Role Administrator'));
      assert.equal(shown(dialog(ME.username)), c.show);
      assert.equal(button(dialog(ME.username), 'SAVE ACCESS').disabled, c.show);
    });
  }
});

describe('TC-1197-19 the ROLES line', () => {
  test('ROLES shows the line exactly', async () => {
    const want =
      "A person can do what any of their roles allows: their own role and the roles of every group they're in. Apps and devices access is separate from these roles, and household members hold no Rasputin role.";
    assert.equal(ROLES_LINE, want);
    const m = await mountWith('/settings/accounts/roles', accountsRoute(apiState()), <RolesTab />);
    cleanups.push(m.unmount);
    assert.ok(m.text().includes(want));
  });
});

describe('TC-1197-20 the drawer reads ownRoles', () => {
  test('Operator is checked from ownRoles; changing only apps sends no set_roles', async () => {
    const p = P({ id: 'p-o', username: 'olive', ownRole: 'operator', effectiveRoles: ['admin', 'operator'], roleFrom: { admin: ['Household admins'] } });
    const m = await mountScreen(apiState({ people: [ME, p] }));
    const d = await openDrawer(m, 'olive');
    assert.equal(box(d, 'Role Operator').checked, true);
    assert.equal(box(d, 'Role Administrator').checked, false);
    await click(radio(d, 'APPS & DEVICES: Administrator'));
    await click(button(dialog('olive'), 'SAVE ACCESS'));
    const kinds = ((bodyOf(posts(m.calls)[0]).changes as Array<{ kind: string }>) ?? []).map((x) => x.kind);
    assert.deepEqual(kinds, ['accounts.grant_access']);
  });
});

describe('TC-1197-21 the screen reads the groups on facts only', () => {
  test('once on mount, again on a frame, a reconnect and a followed Job; never without one', async () => {
    let n = 0;
    const read = async () => {
      n++;
      return { groups: [], apps: [] };
    };
    const m = await mountScreen(apiState({ post: () => json(202, { job: 'jf' }) }), read);
    assert.equal(n, 1, 'on mount');
    await settle();
    await settle();
    assert.equal(n, 1, 'without a fact');
    await frames(socket('/ws/accounts'), { type: 'accounts.changed' });
    assert.equal(n, 2, 'after a frame');
    await reopen(socket('/ws/accounts'));
    assert.equal(n, 3, 'after a reconnect');
    await click(button(m.container, 'UNLOCK'));
    assert.equal(n, 3, 'a change alone reads nothing');
    await frames(socket('/ws/jobs'), { type: 'succeeded', jobId: 'jf', ts: '' });
    assert.equal(n, 4, 'after the followed Job ends');
  });
});

describe('TC-1197-27 the PEOPLE ROLE cell', () => {
  test('every role held, own and from groups', async () => {
    const people = [
      ME,
      P({ id: 'p1', username: 'one', ownRole: 'operator', effectiveRoles: ['admin', 'operator'] }),
      P({ id: 'p2', username: 'two', effectiveRoles: ['admin'], roleFrom: { admin: ['G'] } }),
      P({ id: 'p3', username: 'three', ownRole: 'viewer' }),
      P({ id: 'p4', username: 'four' }),
    ];
    const m = await mountScreen(apiState({ people }));
    const cell = (id: string) => (m.container.querySelector(`tr[data-person="${id}"] [data-role]`)?.textContent ?? '').trim();
    assert.deepEqual(['p1', 'p2', 'p3', 'p4'].map(cell), ['Administrator and Operator', 'Administrator', 'Viewer', 'No role']);
  });
});

// ---------------------------------------------------------------------------
// GIVE ACCESS (TC-1197-28).

describe('TC-1197-28 GIVE ACCESS shows each group with its roles', () => {
  const WAITING = P({ id: 'p-w', username: 'wren', appAccess: '', waiting: true });
  const READ: GroupsRead = {
    groups: [
      { id: 'g-ha', name: 'Household admins', roles: ['admin'] },
      { id: 'g-k', name: 'Kids', roles: ['viewer', 'operator'] },
      { id: 'g-f', name: 'Family' },
    ],
    apps: [],
  };

  async function openGive(s: ApiState) {
    const m = await mountWith('/settings/accounts', accountsRoute(s), <AccountsScreen go={() => {}} />);
    cleanups.push(m.unmount);
    await click(button(m.container.querySelector(`tr[data-person="${WAITING.id}"]`) ?? m.container, 'GIVE ACCESS…'));
    return { m, d: dialog(`GIVE ACCESS TO ${WAITING.username}`) };
  }

  test('roles beside each group that has them; ticking one sends set_groups with its id', async () => {
    const { m, d } = await openGive(apiState({ people: [ME, WAITING], groups: READ }));
    const label = (name: string) => box(d, `Group ${name}`).closest('label');
    assert.equal(label('Household admins')?.querySelector('span')?.textContent, 'Administrator');
    assert.equal(label('Kids')?.querySelector('span')?.textContent, 'Operator and Viewer');
    assert.equal(label('Family')?.querySelector('span') === null, true, 'Family shows role words');
    assert.equal((label('Family')?.textContent ?? '').trim(), 'Family');
    await click(box(d, 'Group Household admins'));
    await click(button(dialog(`GIVE ACCESS TO ${WAITING.username}`), 'GIVE ACCESS'));
    const changes = bodyOf(posts(m.calls)[0]).changes as Array<{ kind: string; spec: Record<string, unknown> }>;
    assert.deepEqual(
      changes.find((c) => c.kind === 'accounts.set_groups'),
      { kind: 'accounts.set_groups', spec: { accountId: WAITING.id, groupIds: ['g-ha'] } },
    );
  });

  for (const c of [
    { name: "the api's sentence", body: { error: 'Rasputin can’t read the accounts right now. Try again.' }, want: 'Rasputin can’t read the accounts right now. Try again.' },
    { name: 'GROUPS_FAILED', body: {}, want: "Rasputin couldn't read the groups. Access can still be given without them." },
  ]) {
    test(`a failed groups read shows ${c.name}, no group boxes, and access can still be given`, async () => {
      const route: Route = accountsRoute(
        apiState({ people: [ME, WAITING], refuse: (call) => (call.url.endsWith('/api/accounts/groups') ? json(503, c.body) : undefined) }),
      );
      const m = await mountWith('/settings/accounts', route, <AccountsScreen go={() => {}} />);
      cleanups.push(m.unmount);
      await click(button(m.container.querySelector(`tr[data-person="${WAITING.id}"]`) ?? m.container, 'GIVE ACCESS…'));
      const d = dialog(`GIVE ACCESS TO ${WAITING.username}`);
      assert.ok((d.textContent ?? '').includes(c.want), d.textContent ?? '');
      assert.equal(d.querySelectorAll('input[type="checkbox"][aria-label^="Group "]').length, 0);
      await click(button(d, 'GIVE ACCESS'));
      assert.equal(posts(m.calls).length, 1);
    });
  }
});

describe('TC-1287-41 set_roles carries roles, never role', () => {
  const setRoles = (cs: { kind: string; spec: object }[]) => cs.filter((c) => c.kind === 'accounts.set_roles').map((c) => c.spec);

  test('GIVE ACCESS sends roles when a role is chosen, and no set_roles for none or without a table', () => {
    const base = { apps: '', groupIds: [], emailTheirs: false };
    assert.deepEqual(setRoles(giveAccessChanges('p1', { ...base, roles: ['operator'] })), [{ accountId: 'p1', roles: ['operator'] }]);
    assert.deepEqual(setRoles(giveAccessChanges('p1', { ...base, roles: [] })), []);
    assert.deepEqual(setRoles(giveAccessChanges('p1', { ...base, roles: null })), []);
  });

  test('SAVE ACCESS sends the whole set, [] for none, and no set_roles when only apps change or without a table', () => {
    const p = P({ id: 'p1', username: 'vera', ownRole: 'viewer', appAccess: 'user' });
    const before = ['viewer'];
    assert.deepEqual(setRoles(accessChanges(p, 'user', ['operator'], before)), [{ accountId: 'p1', roles: ['operator'] }]);
    assert.deepEqual(setRoles(accessChanges(p, 'user', [], before)), [{ accountId: 'p1', roles: [] }]);
    const appsOnly = accessChanges(p, 'admin', ['viewer'], before);
    assert.deepEqual(setRoles(appsOnly), []);
    assert.deepEqual(appsOnly.map((c) => c.kind), ['accounts.grant_access']);
    assert.deepEqual(setRoles(accessChanges(p, 'user', null, before)), []);
    for (const c of [...accessChanges(p, 'user', ['admin'], before), ...giveAccessChanges('p1', { apps: '', roles: ['admin'], groupIds: [], emailTheirs: false })]) {
      assert.equal('role' in c.spec, false);
    }
  });
});
