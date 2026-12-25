// The DOM must exist before react-dom loads: keep this import first.
import { button, click, json, render, type, type Call } from './dom';
import assert from 'node:assert/strict';
import { readdirSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { afterEach, describe, test } from 'node:test';
import type { ReactNode } from 'react';
import AccountsLayout from '../app/(authed)/settings/accounts/layout';
import SettingsAccountsPage from '../app/(authed)/settings/accounts/page';
import { AccountsScreen } from '../components/accounts/AccountsScreen';
import { GroupsTab } from '../components/accounts/GroupsTab';
import { BUILT_IN_NOTE } from '../components/accounts/RoleDrawer';
import { ANY_ACCESS, previewLines, SIGN_IN_AGAIN } from '../components/accounts/roleModel';
import { LAST_ADMIN, OWN_GAIN, REMOVED_ROLE } from '../components/accounts/roleSets';
import { BUILT_IN_TAG, RolesTab } from '../components/accounts/RolesTab';
import { MARK_ANY_ACCESS, MARK_PRIVILEGED } from '../components/accounts/TaskChecklist';
import { READ_FAILED } from '../components/accounts/useAccounts';
import { AccessBanner } from '../components/profile/AccessBanner';
import { AccountSection } from '../components/profile/AccountSection';
import { BANNER_NO_ACCESS } from '../components/profile/copy';
import { TopBar } from '../components/TopBar';
import { roleBadge, routeAllowed, shellFor } from '../lib/access';
import type { Group, GroupsRead, PersonRow } from '../lib/accounts';
import type { CurrentUser } from '../lib/auth';
import { MeContext } from '../lib/me-context';
import type { RoleView } from '../lib/roles';
import { accountsRoute, apiState, KIM, ME, mountWith, person, type ApiState } from './accounts-harness';
import { UI_ROOT } from './forbidden-list';
import { ADMIN_OPS, ME_ADMIN, NONE_OPS, opsNamed, VIEWER_OPS } from './me-fixtures';
import { ADMINISTRATOR, ASSIGNABLE, BUILT_IN_ROLES, HELPERS, OPERATOR, OPS, OPS_READ, refs, SELF_REFS, VIEWER } from './roles-fixtures';

// Identity 11.6, the screens (geekdojo/geekdojo-brain#1290): ROLES, ADD ROLE
// and the role drawer, a person's and a group's roles as sets, the badge and
// Profile on role names, and the pages gated on their own reads. Every render
// and click goes through test/dom.ts, which runs the forbidden-words DOM
// scan. No assertion here compares a DOM node itself.

const cleanups: Array<() => Promise<void> | void> = [];
afterEach(async () => {
  while (cleanups.length) await cleanups.pop()?.();
});

const posts = (calls: Call[]) => calls.filter((c) => c.method === 'POST');
const bodyOf = (c: Call) => JSON.parse(c.body ?? '{}') as { kind?: string; spec?: Record<string, unknown>; changes?: Array<{ kind: string; spec: Record<string, unknown> }> };
/** Every change a POST carried, single or batched. */
const kindsPosted = (calls: Call[]) => posts(calls).flatMap((c) => {
  const b = bodyOf(c);
  return b.changes ? b.changes.map((x) => x.kind) : b.kind ? [b.kind] : [];
});
const ROLE_KINDS = ['accounts.set_roles', 'accounts.set_group_role', 'accounts.define_role', 'accounts.edit_role', 'accounts.delete_role'];
const confirmText = () => (document.querySelector('[role="dialog"][aria-label="CONFIRM"] p')?.textContent ?? '').trim();
const confirms = () => document.querySelectorAll('[role="dialog"][aria-label="CONFIRM"]').length;
const bodyText = () => document.body.textContent ?? '';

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

const roleBoxes = (root: ParentNode) =>
  Array.from(root.querySelectorAll('input[type="checkbox"][aria-label^="Role "]')).map((b) => b.getAttribute('aria-label') ?? '');

function field(root: ParentNode, label: string): HTMLInputElement {
  const f = root.querySelector(`input[aria-label="${label}"]`);
  assert.ok(f, `no field ${label}`);
  return f as HTMLInputElement;
}

const hasButton = (root: ParentNode, name: string) => {
  try {
    button(root, name);
    return true;
  } catch {
    return false;
  }
};

const P = (over: Partial<PersonRow> & { id: string; username: string }) => person(over);
const TABLE: RoleView[] = [...BUILT_IN_ROLES, HELPERS];
/** Helpers without node.reboot, so adding it is a gain. */
const HELPERS_LITE: RoleView = { ...HELPERS, operations: refs('alerts.read') };
const G: Group = { id: 'g-g', name: 'G', roles: ['r-help'] };
const groupsOf = (groups: Group[]): GroupsRead => ({ groups, apps: [] });
const me = (over: Partial<CurrentUser>): CurrentUser => ({ ...ME_ADMIN, sub: ME.id, ...over });

async function mountTab(location: string, s: ApiState, ui: ReactNode, signedIn: CurrentUser = me({})) {
  const m = await mountWith(location, accountsRoute(s), <MeContext.Provider value={signedIn}>{ui}</MeContext.Provider>);
  cleanups.push(m.unmount);
  return m;
}
const mountRoles = (s: ApiState, signedIn?: CurrentUser) => mountTab('/settings/accounts/roles', s, <RolesTab />, signedIn);
const mountGroups = (s: ApiState, signedIn?: CurrentUser) =>
  mountTab(
    '/settings/accounts/groups?id=g-g',
    s,
    <GroupsTab deps={{ readGroups: async () => s.groups ?? groupsOf([]), go: () => {} }} />,
    signedIn,
  );
const mountPeople = (s: ApiState) => mountTab('/settings/accounts', s, <AccountsScreen go={() => {}} />);

async function openRole(m: { container: HTMLElement }, name: string): Promise<HTMLElement> {
  await click(button(m.container.querySelector('table') ?? m.container, name));
  return dialog(name);
}
async function openPerson(m: { container: HTMLElement }, username: string): Promise<HTMLElement> {
  await click(button(m.container, username));
  return dialog(username);
}
async function openGive(m: { container: HTMLElement }, p: PersonRow): Promise<HTMLElement> {
  await click(button(m.container.querySelector(`tr[data-person="${p.id}"]`) ?? m.container, 'GIVE ACCESS…'));
  return dialog(`GIVE ACCESS TO ${p.username}`);
}

// Maya holds Helpers directly, Sam through G.
const MAYA = P({ id: 'p-maya', username: 'maya', displayName: 'Maya Ross', ownRoles: ['r-help'], effectiveRoles: ['r-help'] });
const SAM = P({ id: 'p-sam', username: 'sam', displayName: 'Sam Hill', groupIds: ['g-g'], effectiveRoles: ['r-help'], roleFrom: { 'r-help': ['G'] } });

// ---------------------------------------------------------------------------
// ROLES and the role drawer.

describe('TC-1290-01 / TC-1290-35 the ROLES list', () => {
  test('names, descriptions, the Built-in tag on the three built-in roles only, holders, and operations under their tasks', async () => {
    const m = await mountRoles(apiState({ people: [ME, MAYA, SAM], roles: TABLE, groups: groupsOf([G]) }));
    const row = (id: string) => m.container.querySelector(`tr[data-role="${id}"]`);
    for (const r of TABLE) {
      const t = row(r.id)?.textContent ?? '';
      assert.ok(t.includes(r.name) && t.includes(r.description), `${r.id}: ${t}`);
      assert.equal(row(r.id)?.querySelector('[data-built-in]')?.textContent ?? null, r.builtIn ? BUILT_IN_TAG : null, r.id);
    }
    assert.equal(BUILT_IN_TAG, 'Built-in');
    // TC-1290-35: the built-in descriptions come from /api/roles.
    assert.ok((row('viewer')?.textContent ?? '').includes('Sees the cluster, changes nothing.'));
    assert.equal((row('r-help')?.querySelector('[data-holders]')?.textContent ?? '').trim(), '2');
    const tasks = Array.from(row('r-help')?.querySelectorAll('[data-task]') ?? []);
    assert.deepEqual(tasks.map((t) => t.getAttribute('data-task')), ['view', 'nodes'], 'task order');
    assert.ok((tasks[0].textContent ?? '').startsWith('View') && (tasks[0].textContent ?? '').includes('read alerts'));
    assert.ok((tasks[1].textContent ?? '').startsWith('Nodes') && (tasks[1].textContent ?? '').includes('restart a node'));
  });
});

describe('TC-1290-02 ROLES read failures', () => {
  const SENT = "You can't read the roles.";
  for (const c of [
    { name: "a 403's sentence", roles: () => json(403, { error: SENT, code: 'not_permitted' }), want: SENT },
    { name: 'a network failure', roles: () => Promise.reject(new TypeError('Failed to fetch')) as unknown as Response, want: READ_FAILED },
  ]) {
    test(`${c.name}: the sentence, no rows, no ADD ROLE, nothing sent`, async () => {
      const m = await mountRoles(apiState({ roles: c.roles }));
      assert.ok(m.text().includes(c.want), m.text());
      assert.equal(m.container.querySelectorAll('tr[data-role]').length, 0);
      assert.equal(hasButton(m.container, 'ADD ROLE'), false);
      assert.equal(posts(m.calls).length, 0);
    });
  }

  // TC-1290-02 extension (F-1290-19): the role drawer decides DELETE, the save preview and the
  // own-gain check from the people, so without them there is no drawer.
  const PEOPLE_SENT = "You can't read the people.";
  for (const c of [
    { name: 'the people read pending', people: () => new Promise<Response>(() => {}) as unknown as Response, want: null },
    { name: "the people read refused with a 403's sentence", people: () => json(403, { error: PEOPLE_SENT, code: 'not_permitted' }), want: PEOPLE_SENT },
  ]) {
    test(`${c.name}: the roles listed, no ADD ROLE, no role drawer, nothing sent`, async () => {
      const m = await mountRoles(apiState({ roles: TABLE, refuse: (call) => (call.url.endsWith('/api/accounts') ? c.people() : undefined) }));
      if (c.want) assert.ok(m.text().includes(c.want), m.text());
      assert.equal(m.container.querySelectorAll('tr[data-role]').length, TABLE.length, 'the roles still list');
      assert.equal(hasButton(m.container, 'ADD ROLE'), false);
      const table = m.container.querySelector('table') ?? m.container;
      for (const r of TABLE) assert.equal(hasButton(table, r.name), false, `${r.name} opens no drawer`);
      assert.equal(document.querySelectorAll('[role="dialog"]').length, 0);
      assert.equal(posts(m.calls).length, 0);
    });
  }

  test('positive control: once the people read lands, ADD ROLE and the role drawer open', async () => {
    const m = await mountRoles(apiState({ roles: TABLE }));
    assert.equal(hasButton(m.container, 'ADD ROLE'), true);
    assert.ok(await openRole(m, 'Helpers'));
  });

  test('the roles read but not the operations: the sentence and no checklist', async () => {
    const sentence = "Rasputin can't read the operations right now.";
    const m = await mountRoles(apiState({ operations: () => json(503, { error: sentence }) }));
    assert.ok(m.text().includes(sentence));
    assert.equal(document.querySelectorAll('[data-checklist]').length, 0);
    assert.equal(hasButton(m.container, 'ADD ROLE'), false);
    assert.equal(posts(m.calls).length, 0);
  });
});

describe('TC-1290-03 / TC-1290-35 a built-in role is read-only', () => {
  test('every input disabled, the sentence, DUPLICATE and no DELETE or SAVE ROLE', async () => {
    const m = await mountRoles(apiState({ roles: TABLE }));
    const d = await openRole(m, 'Operator');
    assert.equal(field(d, 'Role name').disabled, true);
    assert.equal(field(d, 'Role description').disabled, true);
    assert.equal(field(d, 'Role description').value, OPERATOR.description, 'TC-1290-35: the description from /api/roles');
    const boxes = Array.from(d.querySelectorAll('input[type="checkbox"]')) as HTMLInputElement[];
    assert.ok(boxes.length > 0);
    for (const b of boxes) assert.equal(b.disabled, true, b.getAttribute('aria-label') ?? '');
    assert.ok((d.textContent ?? '').includes(BUILT_IN_NOTE));
    assert.equal(BUILT_IN_NOTE, 'Built-in roles keep the operations Rasputin gives them. Duplicate this role to change them.');
    assert.equal(hasButton(d, 'DUPLICATE'), true);
    assert.equal(hasButton(d, 'DELETE'), false);
    assert.equal(hasButton(d, 'SAVE ROLE'), false);
  });
});

describe('TC-1290-04 DUPLICATE', () => {
  test('sends one define_role with the source and no operations', async () => {
    const m = await mountRoles(apiState({ roles: TABLE }));
    await click(button(await openRole(m, 'Operator'), 'DUPLICATE'));
    const d = dialog('DUPLICATE Operator');
    await type(field(d, 'Role name'), 'Operator lite');
    await type(field(d, 'Role description'), 'Updates, no secrets');
    await click(button(dialog('DUPLICATE Operator'), 'DUPLICATE'));
    assert.equal(posts(m.calls).length, 1);
    const b = bodyOf(posts(m.calls)[0]);
    assert.deepEqual(b, { kind: 'accounts.define_role', spec: { name: 'Operator lite', description: 'Updates, no secrets', source: 'operator' } });
    assert.equal('operations' in (b.spec ?? {}), false);
  });
});

describe('TC-1290-05 the task checkbox', () => {
  test('mixed with one ticked; ticks all, then clears all', async () => {
    const m = await mountRoles(apiState({ roles: TABLE }));
    await click(button(m.container, 'ADD ROLE'));
    const task = () => box(dialog('ADD ROLE'), 'Task Nodes');
    const nodeOps = OPS.filter((o) => o.task === 'nodes' && o.assignable).map((o) => `Operation ${o.name}`);
    await click(box(dialog('ADD ROLE'), 'Operation node.reboot'));
    assert.equal(task().indeterminate, true);
    assert.equal(task().getAttribute('data-state'), 'mixed');
    await click(task());
    assert.deepEqual(nodeOps.map((l) => box(dialog('ADD ROLE'), l).checked), nodeOps.map(() => true));
    assert.equal(task().indeterminate, false);
    assert.equal(task().getAttribute('data-state'), 'checked');
    await click(task());
    assert.deepEqual(nodeOps.map((l) => box(dialog('ADD ROLE'), l).checked), nodeOps.map(() => false));
    assert.equal(task().getAttribute('data-state'), 'unchecked');
  });
});

describe('TC-1290-06 assignable operations only, and the two marks', () => {
  test('a box per assignable operation; the marks follow privileged and ANY_ACCESS', async () => {
    const m = await mountRoles(apiState({ roles: TABLE }));
    await click(button(m.container, 'ADD ROLE'));
    const d = dialog('ADD ROLE');
    const shown = Array.from(d.querySelectorAll('input[aria-label^="Operation "]')).map((b) => (b.getAttribute('aria-label') ?? '').slice('Operation '.length));
    assert.deepEqual([...shown].sort(), [...ASSIGNABLE].sort());
    for (const n of ['me.read', 'jobs.submit', 'repair']) assert.equal(shown.includes(n), false, n);
    for (const o of OPS.filter((x) => x.assignable)) {
      const row = d.querySelector(`[data-operation="${o.name}"]`);
      assert.equal(row?.querySelector('[data-mark="privileged"]')?.textContent ?? null, o.privileged ? MARK_PRIVILEGED : null, o.name);
      const any = (ANY_ACCESS as readonly string[]).includes(o.name);
      assert.equal(row?.querySelector('[data-mark="any-access"]')?.textContent ?? null, any ? MARK_ANY_ACCESS : null, o.name);
    }
    const alerts = d.querySelector('[data-operation="alerts.read"]');
    assert.equal(alerts?.querySelectorAll('[data-mark]').length, 0);
    assert.equal(MARK_PRIVILEGED, 'Gives administrator-level power');
    assert.equal(MARK_ANY_ACCESS, 'Can give its holder any access');
  });
});

describe('TC-1290-07 ANY_ACCESS is §1.5 list', () => {
  test('exactly the eleven operations', () => {
    assert.deepEqual(
      [...ANY_ACCESS].sort(),
      [
        'accounts.define_role',
        'accounts.edit_role',
        'accounts.reset_password',
        'accounts.set_group_role',
        'accounts.set_groups',
        'accounts.set_roles',
        'apps.host',
        'bmc.sol',
        'console.root_push',
        'console.set_root_password',
        'enroll.set_operator_key',
      ],
    );
  });
});

/** Every key and string value in v. */
function strings(v: unknown): string[] {
  if (typeof v === 'string') return [v];
  if (Array.isArray(v)) return v.flatMap(strings);
  if (v && typeof v === 'object') return Object.entries(v).flatMap(([k, x]) => [k, ...strings(x)]);
  return [];
}

describe('TC-1290-08 saving sends operation numbers, never a task', () => {
  test('ADD ROLE sends define_role with sorted numbers; editing Helpers sends edit_role with the whole set', async () => {
    const m = await mountRoles(apiState({ people: [ME], roles: TABLE }));
    await click(button(m.container, 'ADD ROLE'));
    await type(field(dialog('ADD ROLE'), 'Role name'), 'Night shift');
    await type(field(dialog('ADD ROLE'), 'Role description'), 'Looks after the nodes');
    await click(box(dialog('ADD ROLE'), 'Task Nodes'));
    await click(button(dialog('ADD ROLE'), 'SAVE ROLE'));
    assert.deepEqual(bodyOf(posts(m.calls)[0]), {
      kind: 'accounts.define_role',
      spec: { name: 'Night shift', description: 'Looks after the nodes', operations: [40, 41] },
    });
    await click(button(dialog('ADD ROLE'), 'Close'));
    await click(box(await openRole(m, 'Helpers'), 'Operation metrics.read'));
    await click(button(dialog('Helpers'), 'SAVE ROLE'));
    assert.deepEqual(bodyOf(posts(m.calls)[1]), {
      kind: 'accounts.edit_role',
      spec: { roleId: 'r-help', name: 'Helpers', description: 'Day-to-day help', operations: [3, 13, 40] },
    });
    const taskWords = OPS_READ.tasks.flatMap((t) => [t.id, t.title]);
    for (const c of posts(m.calls)) for (const s of strings(bodyOf(c))) assert.equal(taskWords.includes(s), false, `a task in the body: ${s}`);
  });
});

describe('TC-1290-09 DELETE only when unheld', () => {
  test('unheld: DELETE sends delete_role', async () => {
    const m = await mountRoles(apiState({ people: [ME], roles: TABLE }));
    await click(button(await openRole(m, 'Helpers'), 'DELETE'));
    assert.deepEqual(bodyOf(posts(m.calls)[0]), { kind: 'accounts.delete_role', spec: { roleId: 'r-help' } });
  });

  for (const c of [
    { name: 'held directly', people: [ME, MAYA], groups: [], want: 'Maya Ross still holds this role. Remove it from them first.' },
    { name: 'held by a group', people: [ME], groups: [G], want: 'the G group still holds this role. Remove it from them first.' },
    {
      name: 'waited for',
      people: [ME, P({ id: 'p-dee', username: 'dee', displayName: 'Dee Fox', designated: { roles: ['r-help'] } })],
      groups: [],
      want: 'Dee Fox still holds this role, or is waiting to be given it. Remove it from them first.',
    },
  ]) {
    test(`${c.name}: no DELETE, the sentence naming them`, async () => {
      const m = await mountRoles(apiState({ people: c.people, roles: TABLE, groups: groupsOf(c.groups) }));
      const d = await openRole(m, 'Helpers');
      assert.equal(hasButton(d, 'DELETE'), false);
      assert.ok((d.textContent ?? '').includes(c.want), d.textContent ?? '');
    });
  }

  test("the api's role_held sentence shows as given", async () => {
    const sentence = 'Kim Lee still holds this role. Remove it from them first.';
    const m = await mountRoles(apiState({ people: [ME], roles: TABLE, post: () => json(409, { error: sentence, code: 'role_held' }) }));
    await click(button(await openRole(m, 'Helpers'), 'DELETE'));
    assert.ok((dialog('Helpers').textContent ?? '').includes(sentence));
  });
});

describe('TC-1290-10 the save preview', () => {
  const s = () => apiState({ people: [ME, MAYA, SAM], roles: [...BUILT_IN_ROLES, HELPERS_LITE], groups: groupsOf([G]) });

  test('a privileged gain: each holder by name, the sign-in sentence, nothing sent before CONFIRM', async () => {
    const m = await mountRoles(s());
    await click(box(await openRole(m, 'Helpers'), 'Operation node.reboot'));
    await click(button(dialog('Helpers'), 'SAVE ROLE'));
    assert.equal(confirms(), 1);
    const t = confirmText();
    assert.ok(t.includes('Maya Ross: gains restart a node.') && t.includes('Sam Hill: gains restart a node.'), t);
    assert.ok(t.includes(SIGN_IN_AGAIN), t);
    assert.equal(SIGN_IN_AGAIN, "You'll sign in again to make this change.");
    assert.equal(posts(m.calls).length, 0);
    await click(button(dialog('CONFIRM'), 'CONFIRM'));
    assert.deepEqual(kindsPosted(m.calls), ['accounts.edit_role']);
  });

  test('an unprivileged gain has no sign-in sentence; a removal reads loses', async () => {
    const m = await mountRoles(s());
    await click(box(await openRole(m, 'Helpers'), 'Operation metrics.read'));
    await click(button(dialog('Helpers'), 'SAVE ROLE'));
    assert.ok(confirmText().includes("Maya Ross: gains read a node's metrics."), confirmText());
    assert.equal(confirmText().includes(SIGN_IN_AGAIN), false);
    await click(button(dialog('CONFIRM'), 'CANCEL'));
    await click(box(dialog('Helpers'), 'Operation metrics.read'));
    await click(box(dialog('Helpers'), 'Operation alerts.read'));
    await click(button(dialog('Helpers'), 'SAVE ROLE'));
    assert.ok(confirmText().includes('Maya Ross: loses read alerts.'), confirmText());
    assert.equal(posts(m.calls).length, 0);
  });

  test('five gained: three named, then "and 2 more"', async () => {
    const m = await mountRoles(s());
    const d = await openRole(m, 'Helpers');
    for (const n of ['nodes.read', 'metrics.read', 'node.update', 'node.reboot', 'node.remove']) await click(box(dialog('Helpers'), `Operation ${n}`));
    void d;
    await click(button(dialog('Helpers'), 'SAVE ROLE'));
    assert.ok(confirmText().includes("Maya Ross: gains read nodes, read a node's metrics, update a node and 2 more."), confirmText());
  });
});

describe('TC-1290-11 no preview when nothing changes for a holder', () => {
  // Each holder carries the self task on their row, and Viewer beside Helpers.
  const maya = { ...MAYA, ownRoles: ['r-help', 'viewer'], effectiveRoles: ['r-help', 'viewer'], operations: [...refs('alerts.read', 'node.reboot', 'nodes.read', 'metrics.read'), ...SELF_REFS] };
  const sam = { ...SAM, ownRoles: ['viewer'], effectiveRoles: ['r-help', 'viewer'], operations: [...maya.operations] };

  for (const c of [
    { name: 'a rename', act: async () => type(field(dialog('Helpers'), 'Role name'), 'Helpers 2') },
    { name: 'a gain every holder holds through another role', act: async () => click(box(dialog('Helpers'), 'Operation metrics.read')) },
  ]) {
    test(`${c.name}: no modal, sent at once, no self operation named`, async () => {
      const m = await mountRoles(apiState({ people: [ME, maya, sam], roles: TABLE, groups: groupsOf([G]) }));
      await openRole(m, 'Helpers');
      await c.act();
      await click(button(dialog('Helpers'), 'SAVE ROLE'));
      assert.equal(confirms(), 0);
      assert.deepEqual(kindsPosted(m.calls), ['accounts.edit_role']);
      for (const w of ['jobs.submit', 'ask for a job', "read one's own profile"]) assert.equal(bodyText().includes(w), false, w);
    });
  }

  test('previewLines of no moves is []', () => {
    assert.deepEqual(previewLines([], OPS), []);
  });
});

describe('TC-1290-12 own gain in the role editor', () => {
  const actor = P({ id: 'p-act', username: 'otto', displayName: 'Otto Vale', ownRoles: ['operator', 'r-help'], effectiveRoles: ['operator', 'r-help'] });
  const asActor = me({ sub: actor.id, roleNames: [{ id: 'operator', name: 'Operator' }] });
  const s = () => apiState({ people: [ME, actor], roles: [...BUILT_IN_ROLES, HELPERS_LITE] });

  test('adding an operation the actor lacks is refused; removing one is sent', async () => {
    const m = await mountRoles(s(), asActor);
    await click(box(await openRole(m, 'Helpers'), 'Operation node.remove'));
    await click(button(dialog('Helpers'), 'SAVE ROLE'));
    assert.ok((dialog('Helpers').textContent ?? '').includes(OWN_GAIN));
    assert.equal(OWN_GAIN, "You can't give yourself access. Ask another administrator.");
    assert.equal(posts(m.calls).length, 0);
    assert.equal(confirms(), 0);
    await click(box(dialog('Helpers'), 'Operation node.remove'));
    await click(box(dialog('Helpers'), 'Operation alerts.read'));
    await click(button(dialog('Helpers'), 'SAVE ROLE'));
    assert.deepEqual(kindsPosted(m.calls), ['accounts.edit_role']);
  });

  test('an Administrator adding any operation to a custom role they hold is sent', async () => {
    const admin = { ...ME, ownRoles: ['admin', 'r-help'], effectiveRoles: ['admin', 'r-help'] };
    const m = await mountRoles(apiState({ people: [admin], roles: [...BUILT_IN_ROLES, HELPERS_LITE] }));
    await click(box(await openRole(m, 'Helpers'), 'Operation bmc.sol'));
    await click(button(dialog('Helpers'), 'SAVE ROLE'));
    assert.equal((dialog('Helpers').textContent ?? '').includes(OWN_GAIN), false);
    assert.deepEqual(kindsPosted(m.calls), ['accounts.edit_role']);
  });
});

// ---------------------------------------------------------------------------
// The person drawer, GIVE ACCESS and the group drawer.

const OTHER_ADMIN = P({ id: 'p-oa', username: 'oda', ownRole: 'admin' });

describe('TC-1290-13 the person drawer: own roles as a set', () => {
  const maya = P({
    id: 'p-maya',
    username: 'maya',
    displayName: 'Maya Ross',
    ownRoles: ['operator', 'r-help'],
    effectiveRoles: ['operator', 'r-help', 'viewer'],
    roleFrom: { viewer: ['Household admins'] },
  });

  test('a box per role, the own ones ticked, the groups line by name; the whole set is sent sorted', async () => {
    const m = await mountPeople(apiState({ people: [ME, maya], roles: TABLE }));
    const d = await openPerson(m, 'maya');
    assert.deepEqual(roleBoxes(d), ['Role Administrator', 'Role Operator', 'Role Viewer', 'Role Helpers']);
    assert.deepEqual(['Administrator', 'Operator', 'Viewer', 'Helpers'].map((r) => box(d, `Role ${r}`).checked), [false, true, false, true]);
    assert.equal(d.querySelector('[data-role-from]')?.textContent, 'Their groups give them Viewer (from Household admins).');
    assert.equal(button(d, 'SAVE ACCESS').disabled, true, 'no change, nothing to send');
    await click(box(d, 'Role Viewer'));
    await click(button(dialog('maya'), 'SAVE ACCESS'));
    assert.deepEqual(bodyOf(posts(m.calls)[0]), {
      changes: [{ kind: 'accounts.set_roles', spec: { accountId: 'p-maya', roles: ['operator', 'r-help', 'viewer'] } }],
    });
  });
});

describe("TC-1290-14 one's own drawer", () => {
  test('unticked boxes are disabled with the sentence; a ticked role can be cleared; another drawer is open', async () => {
    const mine = { ...ME, ownRoles: ['admin', 'r-help'], effectiveRoles: ['admin', 'r-help'] };
    const m = await mountPeople(apiState({ people: [mine, OTHER_ADMIN, KIM], roles: TABLE }));
    const d = await openPerson(m, ME.username);
    assert.deepEqual(['Administrator', 'Operator', 'Viewer', 'Helpers'].map((r) => box(d, `Role ${r}`).disabled), [false, true, true, false]);
    assert.ok((d.textContent ?? '').includes(OWN_GAIN));
    await click(box(d, 'Role Helpers'));
    await click(button(dialog(ME.username), 'SAVE ACCESS'));
    assert.deepEqual(bodyOf(posts(m.calls)[0]), { changes: [{ kind: 'accounts.set_roles', spec: { accountId: ME.id, roles: ['admin'] } }] });
    await click(button(dialog(ME.username), 'Close'));
    const k = await openPerson(m, KIM.username);
    assert.equal(Array.from(k.querySelectorAll('input[aria-label^="Role "]')).some((b) => (b as HTMLInputElement).disabled), false);
    assert.equal((k.textContent ?? '').includes(OWN_GAIN), false);
  });
});

describe('TC-1290-15 the last administrator, up front', () => {
  const op = { ...ME, ownRole: 'operator', ownRoles: ['operator'], effectiveRoles: ['operator'] };
  const maya = P({ id: 'p-maya', username: 'maya', ownRoles: ['admin'], effectiveRoles: ['admin'] });

  for (const c of [
    { name: 'the only administrator', people: [op, maya], refused: true },
    { name: 'also an administrator through a group', people: [op, { ...maya, roleFrom: { admin: ['G'] } }], refused: false },
    { name: 'another enabled administrator', people: [op, maya, OTHER_ADMIN], refused: false },
    { name: 'the other administrator is disabled', people: [op, maya, { ...OTHER_ADMIN, enabled: false }], refused: true },
  ]) {
    test(`${c.name}: clearing Administrator is ${c.refused ? 'refused' : 'allowed'}`, async () => {
      const m = await mountPeople(apiState({ people: c.people, roles: TABLE }));
      await click(box(await openPerson(m, 'maya'), 'Role Administrator'));
      const d = dialog('maya');
      assert.equal((d.textContent ?? '').includes(LAST_ADMIN), c.refused);
      assert.equal(button(d, 'SAVE ACCESS').disabled, c.refused);
      await click(button(d, 'SAVE ACCESS'));
      assert.equal(posts(m.calls).length, c.refused ? 0 : 1);
    });
  }
});

describe('TC-1290-16 the group drawer offers every role; the confirmation reads own role sets', () => {
  test('the four roles by name; SAVE ROLES sends set_group_role; only Sam moves', async () => {
    const mayaBoth = { ...MAYA, groupIds: ['g-g'], roleFrom: { 'r-help': ['G'] } };
    const m = await mountGroups(apiState({ people: [ME, mayaBoth, SAM], roles: TABLE, groups: groupsOf([G]) }));
    const d = dialog('G');
    assert.deepEqual(roleBoxes(d), ['Role Administrator', 'Role Operator', 'Role Viewer', 'Role Helpers']);
    await click(box(d, 'Role Helpers'));
    await click(button(dialog('G'), 'SAVE ROLES'));
    assert.ok(confirmText().includes('Sam Hill: Helpers → No role.'), confirmText());
    assert.equal(confirmText().includes('Maya'), false, confirmText());
    await click(button(dialog('CONFIRM'), 'CONFIRM'));
    assert.deepEqual(bodyOf(posts(m.calls)[0]), { kind: 'accounts.set_group_role', spec: { groupId: 'g-g', roles: [] } });
  });

  test('the last-administrator refusal for a group change stays', async () => {
    const a = P({ id: ME.id, username: ME.username, groupIds: ['g-g'], effectiveRoles: ['admin'], roleFrom: { admin: ['G'] } });
    const m = await mountGroups(apiState({ people: [a], roles: TABLE, groups: groupsOf([{ id: 'g-g', name: 'G', roles: ['admin'] }]) }));
    await click(box(dialog('G'), 'Role Administrator'));
    await click(button(dialog('G'), 'SAVE ROLES'));
    assert.ok((dialog('G').textContent ?? '').includes(LAST_ADMIN));
    assert.equal(posts(m.calls).length, 0);
  });
});

describe('TC-1290-17 the group drawer refuses an own gain', () => {
  const opOps = [...OPERATOR.operations, ...SELF_REFS];
  const actor = P({ id: 'p-act', username: 'otto', ownRoles: ['operator'], effectiveRoles: ['operator'], operations: opOps });
  const asActor = me({ sub: actor.id });
  const empty: Group = { id: 'g-g', name: 'G', roles: [], operations: [] };

  test('a member ticking a role that gains: the sentence, nothing sent', async () => {
    const m = await mountGroups(apiState({ people: [ME, { ...actor, groupIds: ['g-g'] }], roles: TABLE, groups: groupsOf([empty]) }), asActor);
    await click(box(dialog('G'), 'Role Helpers'));
    await click(button(dialog('G'), 'SAVE ROLES'));
    assert.ok((dialog('G').textContent ?? '').includes(OWN_GAIN));
    assert.equal(confirms(), 0);
    assert.equal(posts(m.calls).length, 0);
  });

  test("ADD of oneself to a group whose operations one lacks is refused; one whose operations one holds is sent", async () => {
    const gains: Group = { id: 'g-g', name: 'G', roles: ['r-help'], operations: HELPERS.operations };
    const m = await mountGroups(apiState({ people: [ME, actor], roles: TABLE, groups: groupsOf([gains]) }), asActor);
    await click(button(dialog('G'), 'ADD otto'));
    assert.ok((dialog('G').textContent ?? '').includes(OWN_GAIN));
    assert.equal(posts(m.calls).length, 0);
    await m.unmount();
    cleanups.pop();
    const held: Group = { id: 'g-g', name: 'G', roles: ['viewer'], operations: VIEWER.operations };
    const m2 = await mountGroups(apiState({ people: [ME, actor], roles: TABLE, groups: groupsOf([held]) }), asActor);
    await click(button(dialog('G'), 'ADD otto'));
    assert.equal((dialog('G').textContent ?? '').includes(OWN_GAIN), false);
    assert.deepEqual(kindsPosted(m2.calls), ['accounts.set_groups']);
  });

  test('an Administrator is never refused', async () => {
    const admin = { ...ME, groupIds: ['g-g'], operations: [...ADMINISTRATOR.operations, ...SELF_REFS] };
    const m = await mountGroups(apiState({ people: [admin], roles: TABLE, groups: groupsOf([empty]) }));
    await click(box(dialog('G'), 'Role Helpers'));
    await click(button(dialog('G'), 'SAVE ROLES'));
    assert.equal((dialog('G').textContent ?? '').includes(OWN_GAIN), false);
    if (confirms()) await click(button(dialog('CONFIRM'), 'CONFIRM'));
    assert.deepEqual(kindsPosted(m.calls), ['accounts.set_group_role']);
  });
});

describe('TC-1290-18 GIVE ACCESS: roles as a set, and the starts-after-setup hint', () => {
  const waiting = P({ id: 'p-w', username: 'wren', appAccess: '', waiting: true });
  const pending = P({ id: 'p-n', username: 'nina', displayName: 'Nina Rowe', appAccess: '', waiting: true, designated: { roles: [] } });
  const hint = 'This role starts after Nina Rowe finishes setting up their account at the next sign-in.';

  test('Viewer and Helpers are sent as one sorted set; none sends no set_roles', async () => {
    const m = await mountPeople(apiState({ people: [ME, waiting], roles: TABLE }));
    let d = await openGive(m, waiting);
    await click(box(d, 'Role Viewer'));
    await click(box(dialog('GIVE ACCESS TO wren'), 'Role Helpers'));
    await click(button(dialog('GIVE ACCESS TO wren'), 'GIVE ACCESS'));
    const sent = bodyOf(posts(m.calls)[0]).changes ?? [];
    assert.deepEqual(sent.find((c) => c.kind === 'accounts.set_roles'), { kind: 'accounts.set_roles', spec: { accountId: 'p-w', roles: ['r-help', 'viewer'] } });
    await m.unmount();
    cleanups.pop();
    const m2 = await mountPeople(apiState({ people: [ME, waiting], roles: TABLE }));
    d = await openGive(m2, waiting);
    await click(button(d, 'GIVE ACCESS'));
    assert.equal((bodyOf(posts(m2.calls)[0]).changes ?? []).some((c) => c.kind === 'accounts.set_roles'), false);
  });

  test('pending setup: a privileged role or app administrator names when it starts; Viewer alone does not', async () => {
    const m = await mountPeople(apiState({ people: [ME, pending], roles: TABLE }));
    const d = await openGive(m, pending);
    const g = () => dialog('GIVE ACCESS TO nina');
    await click(box(d, 'Role Viewer'));
    assert.equal((g().textContent ?? '').includes(hint), false, 'Viewer');
    await click(box(g(), 'Role Helpers'));
    assert.equal((g().textContent ?? '').includes(hint), true, 'Helpers carries node.reboot');
    await click(box(g(), 'Role Helpers'));
    await click(g().querySelector('input[type="radio"][aria-label="APPS & DEVICES: Administrator"]') as HTMLElement);
    assert.equal((g().textContent ?? '').includes(hint), true, 'app administrator');
  });
});

describe('TC-1290-19 / TC-1290-36 a role table that cannot be read (ERR-CLOSED)', () => {
  const kim = { ...KIM, ownRoles: ['operator'], effectiveRoles: ['operator'] };
  const waiting = P({ id: 'p-w', username: 'wren', appAccess: '', waiting: true });
  const group: Group = { id: 'g-g', name: 'G', roles: ['r-help'] };
  for (const c of [
    { name: 'TC-1290-19 a failed read', roles: () => json(500, { error: "Rasputin can't read the accounts right now. Try again." }), want: "Rasputin can't read the accounts right now. Try again." },
    { name: 'TC-1290-36 a degraded table', roles: () => json(503, { error: "Rasputin can't read the roles yet.", code: 'roles_unavailable' }), want: "Rasputin can't read the roles yet." },
  ]) {
    test(`${c.name}: every role surface shows the sentence, offers no role and sends no role change`, async () => {
      const s = apiState({ people: [ME, kim, waiting], roles: c.roles, groups: groupsOf([group]) });
      const r = await mountRoles(s);
      assert.ok(r.text().includes(c.want));
      assert.equal(r.container.querySelectorAll('tr[data-role]').length, 0);
      assert.equal(hasButton(r.container, 'ADD ROLE'), false);
      await r.unmount();
      cleanups.pop();

      const m = await mountPeople(s);
      const cell = (m.container.querySelector(`tr[data-person="${kim.id}"] [data-role]`)?.textContent ?? '').trim();
      assert.equal(cell, 'operator', 'PEOPLE shows the id');
      const d = await openPerson(m, kim.username);
      assert.ok((d.textContent ?? '').includes(c.want));
      assert.deepEqual(roleBoxes(d), []);
      await click(d.querySelector('input[type="radio"][aria-label="APPS & DEVICES: Administrator"]') as HTMLElement);
      await click(button(dialog(kim.username), 'SAVE ACCESS'));
      assert.deepEqual(kindsPosted(m.calls), ['accounts.grant_access'], 'only the app access');
      await click(button(dialog(kim.username), 'Close'));
      const g = await openGive(m, waiting);
      assert.ok((g.textContent ?? '').includes(c.want));
      assert.deepEqual(roleBoxes(g), []);
      await m.unmount();
      cleanups.pop();

      const gm = await mountGroups(s);
      assert.equal((gm.container.querySelector('tr[data-group="g-g"] [data-roles]')?.textContent ?? '').trim(), 'r-help', 'GROUPS shows the id');
      const gd = dialog('G');
      assert.ok((gd.textContent ?? '').includes(c.want));
      assert.deepEqual(roleBoxes(gd), []);
      assert.equal(hasButton(gd, 'SAVE ROLES'), false);
      assert.equal(bodyText().includes(REMOVED_ROLE), false, 'no Removed role while the table is unread');
      for (const k of ROLE_KINDS) assert.equal(kindsPosted([...m.calls, ...gm.calls]).includes(k), false, k);
    });
  }
});

describe('TC-1290-20 the top bar badge', () => {
  test('renders from me.roleNames', async () => {
    const r = await render(<TopBar me={{ name: 'maya', roleNames: [{ id: 'r-help', name: 'Helpers' }, { id: 'viewer', name: 'Viewer' }] }} />);
    cleanups.push(r.unmount);
    assert.ok((r.container.querySelector('header')?.textContent ?? '').includes('HELPERS +1'));
  });
});

describe('TC-1290-22 the Accounts sub-tabs follow their reads', () => {
  const tabsFor = async (ops: typeof ADMIN_OPS) => {
    const m = await mountWith(
      '/settings/accounts',
      accountsRoute(apiState()),
      <MeContext.Provider value={me({ operations: ops })}>
        <AccountsLayout>
          <SettingsAccountsPage />
        </AccountsLayout>
      </MeContext.Provider>,
    );
    cleanups.push(m.unmount);
    return Array.from(m.container.querySelectorAll('nav[aria-label="Accounts"] a')).map((a) => (a.textContent ?? '').trim());
  };
  const base = [...VIEWER_OPS, ...opsNamed('accounts.read')];

  test('accounts.read alone: no ROLES, ACTIVITY or APPS; PEOPLE stays', async () => {
    const tabs = await tabsFor(base);
    assert.ok(tabs.includes('PEOPLE'));
    for (const t of ['ROLES', 'ACTIVITY', 'APPS']) assert.equal(tabs.includes(t), false, t);
  });

  for (const [label, op] of [
    ['ROLES', 'accounts.read_roles'],
    ['ACTIVITY', 'audit.read'],
    ['APPS', 'identity.clients.read'],
  ] as const) {
    test(`${label} shows with ${op}`, async () => {
      assert.ok((await tabsFor([...base, ...opsNamed(op)])).includes(label));
    });
  }
});

// ---------------------------------------------------------------------------
// TC-1290-23: no page reads a task or an old name, and roleNames is display only.

interface Source {
  file: string;
  text: string;
}

function sources(): Source[] {
  const out: Source[] = [];
  const walk = (dir: string) => {
    // One directory read gives each entry's kind: no separate stat before the read.
    for (const e of readdirSync(dir, { withFileTypes: true })) {
      const p = path.join(dir, e.name);
      if (e.isDirectory()) walk(p);
      else if (e.isFile() && /\.tsx?$/.test(e.name)) out.push({ file: path.relative(UI_ROOT, p).split(path.sep).join('/'), text: readFileSync(p, 'utf8') });
    }
  };
  for (const d of ['app', 'components', 'lib']) walk(path.join(UI_ROOT, d));
  return out;
}

const ROLE_NAMES_READERS = [
  'lib/access.ts',
  'lib/auth.ts',
  'components/TopBar.tsx',
  'components/profile/AccountSection.tsx',
  'components/profile/AccessBanner.tsx',
  'components/profile/AccountScreen.tsx',
];
const TASK_READERS = ['components/accounts/roleModel.ts', 'components/accounts/TaskChecklist.tsx'];
const GATES = ['routeAllowed', 'holds', 'shellFor', 'settingsTabsFor'];

/** The body of the exported function name in text, to its closing brace at column 0. */
function fnBody(text: string, name: string): string {
  const i = text.indexOf(`export function ${name}`);
  if (i < 0) return '';
  const j = text.indexOf('\n}', i);
  return text.slice(i, j < 0 ? undefined : j);
}

/** Each forbidden read in files, as "file: what". */
function scan(files: Source[]): string[] {
  const out: string[] = [];
  for (const { file, text } of files) {
    const code = text.replace(/^\s*\/\/.*$/gm, '').replace(/\/\*[\s\S]*?\*\//g, '');
    if (code.includes('/api/accounts/roles')) out.push(`${file}: the matrix route`);
    if (/\b(me|user|u|current|currentUser)\??\.role\b/.test(code)) out.push(`${file}: me.role`);
    if (/\b(me|user|u|current|currentUser)\??\.capabilities\b/.test(code)) out.push(`${file}: me.capabilities`);
    for (const w of ['ROLE_CHOICES', 'isPrivileged', 'roleWord']) if (new RegExp(`\\b${w}\\b`).test(code)) out.push(`${file}: ${w}`);
    if (!TASK_READERS.includes(file) && /\.task\b(?!\s*\.)/.test(code)) out.push(`${file}: an operation's task`);
    if (/roles?\b[\w.?]*\s*(===|!==|\.includes\()\s*['"]admin['"]/i.test(code))
      out.push(`${file}: the admin role id`);
    if (/\broleNames\b/.test(code) && !ROLE_NAMES_READERS.includes(file)) out.push(`${file}: roleNames`);
    if (file === 'lib/access.ts') for (const g of GATES) if (/\broleNames\b/.test(fnBody(code, g))) out.push(`${file}: roleNames in ${g}`);
  }
  return out;
}

describe('TC-1290-23 the source scan', () => {
  test('the tree reads no forbidden name', () => {
    assert.deepEqual(scan(sources()), []);
  });

  test("the admin id is only roleSets' ADMINISTRATOR_ROLE_ID", () => {
    const hits = sources().filter((s) => /ADMINISTRATOR_ROLE_ID\s*=\s*'admin'/.test(s.text)).map((s) => s.file);
    assert.deepEqual(hits, ['components/accounts/roleSets.ts']);
  });

  // Positive controls: one seeded file per pattern makes the scan fail.
  for (const [what, file, text] of [
    ['the matrix route', 'lib/x.ts', "jsonFetch('/api/accounts/roles')"],
    ['me.role', 'components/x.tsx', 'const b = me.role;'],
    ['me.capabilities', 'components/x.tsx', 'if (me?.capabilities) {}'],
    ['ROLE_CHOICES', 'components/x.tsx', 'ROLE_CHOICES.map(f)'],
    ['isPrivileged', 'components/x.tsx', "isPrivileged('admin', '')"],
    ['roleWord', 'components/x.tsx', "roleWord('admin')"],
    ["an operation's task", 'components/x.tsx', "if (op.task === 'iam') {}"],
    ['the admin role id', 'components/x.tsx', "if (p.ownRoles.includes('admin')) {}"],
    ['roleNames', 'components/x.tsx', 'me.roleNames.length'],
    ['roleNames in routeAllowed', 'lib/access.ts', 'export function routeAllowed(me) {\n  return me.roleNames.length > 0;\n}'],
  ] as const) {
    test(`a seeded ${what} fails the scan`, () => {
      const hits = scan([{ file, text }]);
      assert.ok(hits.some((h) => h.endsWith(what)), `${what}: ${JSON.stringify(hits)}`);
    });
  }
});

// ---------------------------------------------------------------------------
// Profile, the designation and a removed role.

describe('TC-1290-26 Profile shows role names', () => {
  test('Helpers: the name, and no banner', async () => {
    const helpers: Pick<CurrentUser, 'roleNames' | 'appAccess'> = { roleNames: [{ id: 'r-help', name: 'Helpers' }], appAccess: 'none' };
    const a = await render(<AccountSection me={helpers} account={null} client={{ setDisplayName: async () => ({ type: 'jobs', jobs: [] }) }} go={() => {}} canEdit />);
    cleanups.push(a.unmount);
    assert.ok((a.container.textContent ?? '').includes('RASPUTIN ROLEHelpers'), a.container.textContent ?? '');
    const b = await render(<AccessBanner me={helpers} />);
    cleanups.push(b.unmount);
    assert.equal((b.container.textContent ?? '').includes(BANNER_NO_ACCESS), false);
  });

  test('no role names: NONE, and the banner', async () => {
    const none: Pick<CurrentUser, 'roleNames' | 'appAccess'> = { roleNames: [], appAccess: 'none' };
    const a = await render(<AccountSection me={none} account={null} client={{ setDisplayName: async () => ({ type: 'jobs', jobs: [] }) }} go={() => {}} canEdit />);
    cleanups.push(a.unmount);
    assert.ok((a.container.textContent ?? '').includes('RASPUTIN ROLENONE'));
    const b = await render(<AccessBanner me={none} />);
    cleanups.push(b.unmount);
    assert.ok((b.container.textContent ?? '').includes(BANNER_NO_ACCESS));
  });
});

describe('TC-1290-28 / TC-1290-34 the designation and a removed role', () => {
  test('STARTS AT NEXT SIGN-IN names the designated roles; a role the table lacks reads Removed role', async () => {
    const dee = P({ id: 'p-dee', username: 'dee', designated: { roles: ['operator', 'r-help'] } });
    const gone = P({ id: 'p-gone', username: 'gus', designated: { roles: ['r-gone'] } });
    const m = await mountPeople(apiState({ people: [ME, dee, gone], roles: TABLE }));
    const fact = (d: HTMLElement) => d.textContent ?? '';
    assert.ok(fact(await openPerson(m, 'dee')).includes('STARTS AT NEXT SIGN-INOperator and Helpers'), fact(dialog('dee')));
    await click(button(dialog('dee'), 'Close'));
    assert.ok(fact(await openPerson(m, 'gus')).includes(`STARTS AT NEXT SIGN-IN${REMOVED_ROLE}`), fact(dialog('gus')));
    assert.equal(bodyText().includes('r-gone'), false);
  });
});

describe('TC-1290-34 a role a whole table no longer holds', () => {
  test('GROUPS and the drawer read Removed role, never offer it, and save without it', async () => {
    const g: Group = { id: 'g-g', name: 'G', roles: ['operator', 'r-gone'] };
    const m = await mountGroups(apiState({ people: [ME], roles: TABLE, groups: groupsOf([g]) }));
    assert.equal((m.container.querySelector('tr[data-group="g-g"] [data-roles]')?.textContent ?? '').trim(), `Operator and ${REMOVED_ROLE}`);
    const d = dialog('G');
    assert.ok((d.querySelector('[data-removed-role]')?.textContent ?? '').includes(REMOVED_ROLE));
    assert.deepEqual(roleBoxes(d), ['Role Administrator', 'Role Operator', 'Role Viewer', 'Role Helpers']);
    await click(box(d, 'Role Viewer'));
    await click(button(dialog('G'), 'SAVE ROLES'));
    assert.deepEqual(bodyOf(posts(m.calls)[0]), { kind: 'accounts.set_group_role', spec: { groupId: 'g-g', roles: ['operator', 'viewer'] } });
    assert.equal(bodyText().includes('r-gone'), false);
  });

  test('the badge counts only the names the api gave', () => {
    assert.equal(roleBadge([{ id: 'r-help', name: 'Helpers' }]), 'HELPERS');
    assert.equal(roleBadge([]), null);
  });
});

describe('TC-1290-33 (UI) an account session with an Administrator role name stays in the account shell', () => {
  test('the self operations alone: the account shell, PROFILE only', () => {
    const acct = { sub: 's', name: 'maya', roles: [], roleNames: [{ id: 'admin', name: 'Administrator' }], operations: NONE_OPS, session: 'account' } as CurrentUser;
    assert.equal(shellFor(acct), 'account');
    assert.equal(routeAllowed(acct, '/settings/accounts'), false);
    assert.equal(routeAllowed(acct, '/profile'), true);
  });
});

// ---------------------------------------------------------------------------
// TC-1290-44: the start-sweep door's refusal, shown where the change was asked.

describe('TC-1290-44 a drawer opened before a degraded start shows the refusal and changes nothing', () => {
  const SENTENCE =
    "Rasputin couldn't finish updating accounts, so the change wasn't started. It keeps trying on its own, and account changes are paused until it succeeds.";
  const refuse = () => json(503, { code: 'accounts_update_failed', error: SENTENCE });
  const kim = { ...KIM, ownRoles: [], effectiveRoles: [] };
  const waiting = P({ id: 'p-w', username: 'wren', appAccess: '', waiting: true });

  test('the person drawer and GIVE ACCESS', async () => {
    const m = await mountPeople(apiState({ people: [ME, kim, waiting], roles: TABLE, post: refuse }));
    const row = () => (m.container.querySelector(`tr[data-person="${kim.id}"]`)?.textContent ?? '').trim();
    const before = row();
    await click(box(await openPerson(m, kim.username), 'Role Viewer'));
    await click(button(dialog(kim.username), 'SAVE ACCESS'));
    assert.ok((dialog(kim.username).textContent ?? '').includes(SENTENCE));
    assert.equal(row(), before);
    assert.equal(posts(m.calls).length, 1);
    await click(button(dialog(kim.username), 'Close'));
    await click(box(await openGive(m, waiting), 'Role Viewer'));
    await click(button(dialog('GIVE ACCESS TO wren'), 'GIVE ACCESS'));
    assert.ok((dialog('GIVE ACCESS TO wren').textContent ?? '').includes(SENTENCE));
    assert.equal(posts(m.calls).length, 2);
  });

  test("the group drawer's SAVE ROLES", async () => {
    const g: Group = { id: 'g-g', name: 'G', roles: [] };
    const m = await mountGroups(apiState({ people: [ME], roles: TABLE, groups: groupsOf([g]), post: refuse }));
    await click(box(dialog('G'), 'Role Viewer'));
    await click(button(dialog('G'), 'SAVE ROLES'));
    assert.ok((dialog('G').textContent ?? '').includes(SENTENCE));
    assert.equal((m.container.querySelector('tr[data-group="g-g"] [data-roles]')?.textContent ?? '').trim(), '—');
    assert.equal(posts(m.calls).length, 1);
  });
});
