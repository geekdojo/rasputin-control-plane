import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import {
  firstRunBannerShown,
  landingFor,
  PROFILE_PATH,
  roleBadge,
  routeNeed,
  routeAllowed,
  sameAccess,
  settingsTabsFor,
  shellFor,
  waitingShown,
  type Me,
} from '../lib/access';
import type { CurrentUser } from '../lib/auth';
import { ADMIN_OPS, NONE_OPS, OPERATOR_OPS, VIEWER_OPS, opsWithout } from './me-fixtures';

function me(operations: unknown, extra: Partial<CurrentUser> = {}): CurrentUser {
  return { sub: 's', name: 'n', roles: [], roleNames: [], ...extra, operations } as CurrentUser;
}

// TC-319-26/27 (geekdojo/geekdojo-brain#319): Profile is /profile, not a
// Settings tab, and /settings itself needs settings.read (it goes on to
// CLUSTER).
const TABS = [
  { label: 'ACCOUNTS', href: '/settings/accounts' },
  { label: 'CLUSTER', href: '/settings/cluster' },
  { label: 'NODE ACCESS', href: '/settings/node-access' },
];
const ROUTES = ['/', '/apps', '/profile', '/settings', '/settings/cluster', '/settings/node-access', '/settings/accounts'];

interface Row {
  name: string;
  me: Me;
  shell: 'none' | 'console' | 'account';
  banner: boolean;
  tabs: string[];
  allowed: string[];
}

const ALL_TABS = ['ACCOUNTS', 'CLUSTER', 'NODE ACCESS'];
const READ_TABS = ['CLUSTER', 'NODE ACCESS'];
const READ_ROUTES = ROUTES.filter((r) => r !== '/settings/accounts');
const refused = (name: string, m: Me): Row => ({ name, me: m, shell: 'account', banner: false, tabs: [], allowed: [] });

// TC-1022-04: every surface against the role-by-surface table.
const TABLE: Row[] = [
  { name: 'admin', me: me(ADMIN_OPS, { roleNames: [{ id: 'admin', name: 'Administrator' }] }), shell: 'console', banner: true, tabs: ALL_TABS, allowed: ROUTES },
  { name: 'operator', me: me(OPERATOR_OPS, { roleNames: [{ id: 'operator', name: 'Operator' }] }), shell: 'console', banner: false, tabs: READ_TABS, allowed: READ_ROUTES },
  { name: 'viewer', me: me(VIEWER_OPS, { roleNames: [{ id: 'viewer', name: 'Viewer' }] }), shell: 'console', banner: false, tabs: READ_TABS, allowed: READ_ROUTES },
  { name: 'no role', me: me(NONE_OPS), shell: 'account', banner: false, tabs: [], allowed: ['/profile'] },
  {
    name: 'pre-update',
    me: me(ADMIN_OPS, { roleNames: [{ id: 'admin', name: 'Administrator' }], preUpdate: { needsPassword: true } }),
    shell: 'console',
    banner: true,
    tabs: ALL_TABS,
    allowed: ROUTES,
  },
  refused('unknown-only', me([{ no: 900, name: 'VIEW' }, { no: 2, name: 'nodes.read ' }, { no: 2, name: 'admin' }])),
  refused('operations missing', { sub: 's', name: 'n', roles: [], roleNames: [] } as unknown as CurrentUser),
  refused('operations null', me(null)),
  refused('operations a string', me('nodes.read')),
  refused('operations a number', me(7)),
  { name: 'null me', me: null, shell: 'none', banner: false, tabs: [], allowed: [] },
];

describe('TC-1022-04 access.ts against the role-by-surface table', () => {
  for (const row of TABLE) {
    test(row.name, () => {
      const shell = shellFor(row.me);
      assert.equal(shell, row.shell, 'shell');
      // The side nav and the summary are the console shell's: they render
      // exactly when the shell is console.
      assert.equal(shell === 'console', row.shell === 'console', 'console surfaces');
      assert.equal(firstRunBannerShown(row.me, { completed: false }, '/'), row.banner, 'first-run banner on /');
      assert.deepEqual(
        settingsTabsFor(row.me, TABS).map((t) => t.label),
        row.tabs,
        'settings tabs',
      );
      for (const r of ROUTES) assert.equal(routeAllowed(row.me, r), row.allowed.includes(r), `routeAllowed ${r}`);
    });
  }

  test('a page prefix matches on a segment boundary', () => {
    const viewer = me(VIEWER_OPS);
    assert.equal(routeAllowed(viewer, '/settings/accountsx'), true, '/settings/accountsx is not /settings/accounts');
    assert.equal(routeAllowed(viewer, '/settings/accounts/roles'), false);
    assert.equal(routeAllowed(me(NONE_OPS), '/settings/cluster'), false);
  });

  test('the banner needs incomplete, known setup and is never on /setup', () => {
    const admin = me(ADMIN_OPS);
    assert.equal(firstRunBannerShown(admin, { completed: true }, '/'), false);
    assert.equal(firstRunBannerShown(admin, null, '/'), false);
    assert.equal(firstRunBannerShown(admin, { completed: false }, '/setup'), false);
  });
});

describe('TC-1022-26 waitingShown is the ACCOUNTS tab rule', () => {
  // The ACCOUNTS (n) badge and the Settings dot show for admin and the
  // pre-update session with the admin list, and for no other TC-1022-04 row.
  const shown = ['admin', 'pre-update'];
  for (const row of TABLE) {
    test(row.name, () => {
      assert.equal(waitingShown(row.me), shown.includes(row.name), 'waitingShown');
      assert.equal(waitingShown(row.me), routeAllowed(row.me, '/settings/accounts'), 'the ACCOUNTS tab rule');
    });
  }
});

describe('landingFor, roleBadge and sameAccess', () => {
  test('landing: Profile without a read-flag operation, never reading setup; else / or /setup', async () => {
    let reads = 0;
    const completed = (v: boolean) => async () => {
      reads++;
      return v;
    };
    assert.equal(await landingFor(me(NONE_OPS), completed(true)), '/profile');
    assert.equal(reads, 0, 'a role-less landing read the setup state');
    assert.equal(await landingFor(me(ADMIN_OPS), completed(true)), '/');
    assert.equal(await landingFor(me(VIEWER_OPS), completed(false)), '/setup');
  });

  test('TC-319-26 routeNeed: /profile needs me.read, and bare /settings needs settings.read', () => {
    assert.equal(routeNeed('/profile'), 'me.read');
    assert.equal(routeNeed('/settings'), 'settings.read');
    assert.equal(PROFILE_PATH, '/profile');
    assert.equal(routeAllowed(me(NONE_OPS), '/settings'), false, 'the account shell renders NoAccess at /settings');
  });

  // TC-1290-20: the badge is the first role name, then " +N"; nothing for none or a malformed list.
  test('roleBadge names the first role and counts the rest', () => {
    assert.equal(roleBadge([]), null);
    assert.equal(roleBadge([{ id: 'r-help', name: 'Helpers' }]), 'HELPERS');
    assert.equal(
      roleBadge([
        { id: 'admin', name: 'Administrator' },
        { id: 'viewer', name: 'Viewer' },
        { id: 'r-help', name: 'Helpers' },
      ]),
      'ADMINISTRATOR +2',
    );
    for (const r of [undefined, null, 'admin', 7, {}, [{ id: 'admin' }], [{ id: 'admin', name: '' }], [null]]) assert.equal(roleBadge(r), null, JSON.stringify(r));
  });

  // TC-1285-24: sameAccess compares operation sets, role names, name and appAccess.
  test('sameAccess compares known operations, role names and name', () => {
    const a = me(ADMIN_OPS, { roleNames: [{ id: 'admin', name: 'Administrator' }], name: 'x' });
    assert.equal(sameAccess(a, me([...ADMIN_OPS].reverse(), { roleNames: [{ id: 'admin', name: 'Administrator' }], name: 'x' })), true, 'order');
    assert.equal(sameAccess(a, me([...ADMIN_OPS, { no: 999, name: 'bogus' }], { roleNames: [{ id: 'admin', name: 'Administrator' }], name: 'x' })), true, 'unknown ignored');
    assert.equal(sameAccess(a, me(opsWithout(ADMIN_OPS, 'accounts.read'), { roleNames: [{ id: 'admin', name: 'Administrator' }], name: 'x' })), false, 'an operation');
    assert.equal(sameAccess(a, me(ADMIN_OPS, { roleNames: [{ id: 'operator', name: 'Operator' }], name: 'x' })), false, 'role names');
    assert.equal(sameAccess(a, me(ADMIN_OPS, { roleNames: [{ id: 'admin', name: 'Administrator' }], name: 'y' })), false, 'name');
    // TC-319-26: a change of app access is a change (the banner swaps).
    const u = me(NONE_OPS, { name: 'x', appAccess: 'none' });
    assert.equal(sameAccess(u, me(NONE_OPS, { name: 'x', appAccess: 'user' })), false, 'appAccess');
    assert.equal(sameAccess(u, me(NONE_OPS, { name: 'x' })), false, 'appAccess read, then not');
    assert.equal(sameAccess(u, me(NONE_OPS, { name: 'x', appAccess: 'none' })), true, 'the same appAccess');
    assert.equal(sameAccess(a, null), false);
    assert.equal(sameAccess(null, null), true);
  });
});

describe('role names and the Accounts sub-tabs (geekdojo/geekdojo-brain#1290)', () => {
  // TC-1290-21: a renamed role is a change; identical names and operations are not; a stray role key is ignored.
  test('sameAccess compares roleNames, not a role key', () => {
    const helpers = me(VIEWER_OPS, { roleNames: [{ id: 'r-help', name: 'Helpers' }] });
    assert.equal(sameAccess(helpers, me(VIEWER_OPS, { roleNames: [{ id: 'r-help', name: 'Helpers 2' }] })), false, 'renamed');
    assert.equal(sameAccess(helpers, me(VIEWER_OPS, { roleNames: [{ id: 'r-help', name: 'Helpers' }] })), true, 'identical');
    const stray = { ...me(VIEWER_OPS, { roleNames: [{ id: 'r-help', name: 'Helpers' }] }), role: 'admin' } as CurrentUser;
    assert.equal(sameAccess(helpers, stray), true, 'a stray role key');
  });

  // TC-1290-22: ROLES, ACTIVITY and APPS each gate on their own read.
  const SUBS: Array<[string, 'accounts.read_roles' | 'audit.read' | 'identity.clients.read']> = [
    ['/settings/accounts/roles', 'accounts.read_roles'],
    ['/settings/accounts/activity', 'audit.read'],
    ['/settings/accounts/apps', 'identity.clients.read'],
  ];
  const ACCOUNTS_ONLY = [{ no: 2, name: 'nodes.read' }, ...ADMIN_OPS.filter((o) => o.name === 'accounts.read')];
  test('each sub-tab needs its own read', () => {
    const tabs = [{ href: '/settings/accounts' }, ...SUBS.map(([href]) => ({ href }))];
    const only = me(ACCOUNTS_ONLY);
    assert.deepEqual(settingsTabsFor(only, tabs), [{ href: '/settings/accounts' }], 'accounts.read alone keeps PEOPLE only');
    for (const [path, op] of SUBS) {
      assert.equal(routeNeed(path), op, path);
      assert.equal(routeAllowed(only, path), false, `${path} with accounts.read alone`);
      const plus = me([...ACCOUNTS_ONLY, ...ADMIN_OPS.filter((o) => o.name === op)]);
      assert.equal(routeAllowed(plus, path), true, `${path} with ${op}`);
      assert.deepEqual(settingsTabsFor(plus, tabs), [{ href: '/settings/accounts' }, { href: path }], `${path} tab`);
    }
  });
});
