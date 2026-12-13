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
import { ADMIN_CAPS, OPERATOR_CAPS, VIEWER_CAPS } from './me-fixtures';

function me(capabilities: unknown, extra: Partial<CurrentUser> = {}): CurrentUser {
  return { sub: 's', name: 'n', roles: [], role: null, ...extra, capabilities } as CurrentUser;
}

// TC-319-26/27 (geekdojo/geekdojo-brain#319): Profile is /profile, not a
// Settings tab, and /settings itself needs view (it goes on to CLUSTER).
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
  { name: 'admin', me: me(ADMIN_CAPS, { role: 'admin' }), shell: 'console', banner: true, tabs: ALL_TABS, allowed: ROUTES },
  { name: 'operator', me: me(OPERATOR_CAPS, { role: 'operator' }), shell: 'console', banner: false, tabs: READ_TABS, allowed: READ_ROUTES },
  { name: 'viewer', me: me(VIEWER_CAPS, { role: 'viewer' }), shell: 'console', banner: false, tabs: READ_TABS, allowed: READ_ROUTES },
  { name: 'no role', me: me(['self']), shell: 'account', banner: false, tabs: [], allowed: ['/profile'] },
  {
    name: 'pre-update',
    me: me(ADMIN_CAPS, { role: 'admin', preUpdate: { needsPassword: true } }),
    shell: 'console',
    banner: true,
    tabs: ALL_TABS,
    allowed: ROUTES,
  },
  refused('unknown-only', me(['VIEW', 'iam ', 'admin', 'apps.hosts'])),
  refused('capabilities missing', { sub: 's', name: 'n', roles: [], role: null } as unknown as CurrentUser),
  refused('capabilities null', me(null)),
  refused('capabilities a string', me('view')),
  refused('capabilities a number', me(7)),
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

  test('an unlisted path needs view, matched on a segment boundary', () => {
    const viewer = me(VIEWER_CAPS);
    assert.equal(routeAllowed(viewer, '/settings/accountsx'), true, '/settings/accountsx is not /settings/accounts');
    assert.equal(routeAllowed(viewer, '/settings/accounts/roles'), false);
    assert.equal(routeAllowed(me(['self']), '/settings/cluster'), false);
  });

  test('the banner needs incomplete, known setup and is never on /setup', () => {
    const admin = me(ADMIN_CAPS);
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
  test('landing: Profile without view, never reading setup; else / or /setup', async () => {
    let reads = 0;
    const completed = (v: boolean) => async () => {
      reads++;
      return v;
    };
    assert.equal(await landingFor(me(['self']), completed(true)), '/profile');
    assert.equal(reads, 0, 'a role-less landing read the setup state');
    assert.equal(await landingFor(me(ADMIN_CAPS), completed(true)), '/');
    assert.equal(await landingFor(me(VIEWER_CAPS), completed(false)), '/setup');
  });

  test('TC-319-26 routeNeed: /profile needs self, and bare /settings needs view', () => {
    assert.equal(routeNeed('/profile'), 'self');
    assert.equal(routeNeed('/settings'), 'view');
    assert.equal(PROFILE_PATH, '/profile');
    assert.equal(routeAllowed(me(['self']), '/settings'), false, 'the account shell renders NoAccess at /settings');
  });

  test('roleBadge names the three roles and nothing else', () => {
    assert.equal(roleBadge('admin'), 'ADMIN');
    assert.equal(roleBadge('operator'), 'OPERATOR');
    assert.equal(roleBadge('viewer'), 'VIEWER');
    for (const r of [null, undefined, 'root', 'Admin', 7]) assert.equal(roleBadge(r), null, String(r));
  });

  test('sameAccess compares known capabilities, role and name', () => {
    const a = me(ADMIN_CAPS, { role: 'admin', name: 'x' });
    assert.equal(sameAccess(a, me([...ADMIN_CAPS].reverse(), { role: 'admin', name: 'x' })), true, 'order');
    assert.equal(sameAccess(a, me([...ADMIN_CAPS, 'bogus'], { role: 'admin', name: 'x' })), true, 'unknown ignored');
    assert.equal(sameAccess(a, me(ADMIN_CAPS.filter((c) => c !== 'iam'), { role: 'admin', name: 'x' })), false, 'a capability');
    assert.equal(sameAccess(a, me(ADMIN_CAPS, { role: 'operator', name: 'x' })), false, 'role');
    assert.equal(sameAccess(a, me(ADMIN_CAPS, { role: 'admin', name: 'y' })), false, 'name');
    // TC-319-26: a change of app access is a change (the banner swaps).
    const u = me(['self'], { name: 'x', appAccess: 'none' });
    assert.equal(sameAccess(u, me(['self'], { name: 'x', appAccess: 'user' })), false, 'appAccess');
    assert.equal(sameAccess(u, me(['self'], { name: 'x' })), false, 'appAccess read, then not');
    assert.equal(sameAccess(u, me(['self'], { name: 'x', appAccess: 'none' })), true, 'the same appAccess');
    assert.equal(sameAccess(a, null), false);
    assert.equal(sameAccess(null, null), true);
  });
});
