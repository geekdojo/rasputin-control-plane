import assert from 'node:assert/strict';
import { readdirSync } from 'node:fs';
import path from 'node:path';
import { describe, test } from 'node:test';
import { firstRunBannerShown, holds, landingFor, operationsOf, routeAllowed, routeNeed, shellFor, type Me } from '../lib/access';
import type { CurrentUser } from '../lib/auth';
import { OPERATIONS } from '../lib/operations.gen';
import { UI_ROOT } from './forbidden-list';
import { ADMIN_OPS, NONE_OPS, OPERATOR_OPS, VIEWER_OPS, opsNamed } from './me-fixtures';

// The console's access rules on operations (geekdojo/geekdojo-brain#1285).

function me(operations: unknown): CurrentUser {
  return { sub: 's', name: 'n', roles: [], roleNames: [], operations } as CurrentUser;
}

describe('TC-1285-21 operationsOf and holds fail closed', () => {
  const nodesRead = OPERATIONS['nodes.read'].no;
  const malformed: Array<[string, Me]> = [
    ['operations missing', { sub: 's', name: 'n', roles: [], roleNames: [] } as unknown as CurrentUser],
    ['operations null', me(null)],
    ['operations a string', me('nodes.read')],
    ['operations an object', me({ no: nodesRead, name: 'nodes.read' })],
    ['entries not objects', me(['nodes.read', nodesRead, null, true])],
    ['a non-number no', me([{ no: String(nodesRead), name: 'nodes.read' }])],
    ['a non-string name', me([{ no: nodesRead, name: 2 }])],
    ['an unknown name', me([{ no: nodesRead, name: 'nodes.view' }])],
    ['a known name with the wrong number', me([{ no: nodesRead + 1, name: 'nodes.read' }])],
    ['the old capabilities', { sub: 's', name: 'n', roles: [], roleNames: [], capabilities: ['system', 'view'] } as unknown as CurrentUser],
  ];
  for (const [name, m] of malformed) {
    test(name, () => {
      assert.equal(operationsOf(m).size, 0, 'operations');
      assert.equal(holds(m, 'nodes.read'), false, 'holds nodes.read');
      assert.equal(shellFor(m), 'account', 'shell');
    });
  }
  test('an absent me holds nothing and renders no shell', () => {
    for (const m of [undefined, null]) {
      assert.equal(holds(m, 'nodes.read'), false);
      assert.equal(shellFor(m), 'none');
    }
  });
  test('a duplicate entry counts once', () => {
    const m = me([...opsNamed('nodes.read'), ...opsNamed('nodes.read')]);
    assert.deepEqual([...operationsOf(m)], ['nodes.read']);
    assert.equal(holds(m, 'nodes.read'), true);
  });
});

type Role = 'admin' | 'operator' | 'viewer' | 'none';

// The 32 (authed) pages at 496f2170, and Accounts → APPS, which
// geekdojo/geekdojo-brain#1032 adds after it under /settings/accounts.
const FROZEN_PAGES = [
  '/',
  '/alerts',
  '/app-catalog',
  '/apps',
  '/console',
  '/firewall',
  '/firewall/advanced',
  '/firewall/port-forwards',
  '/firewall/rules',
  '/firewall/wan',
  '/firewall/wireguard',
  '/mesh',
  '/mesh/advanced',
  '/mesh/devices',
  '/mesh/keys',
  '/mesh/routes',
  '/metrics',
  '/profile',
  '/settings',
  '/settings/accounts',
  '/settings/accounts/activity',
  '/settings/accounts/apps',
  '/settings/accounts/claims',
  '/settings/accounts/groups',
  '/settings/accounts/radius',
  '/settings/accounts/roles',
  '/settings/accounts/sign-in',
  '/settings/cluster',
  '/settings/node-access',
  '/setup',
  '/storage',
  '/tasks',
  '/updates',
];

// TC-1233-71: pages added since, each under a frozen page and needing what that page
// needs: geekdojo/geekdojo-brain#1233's runner pool page under /apps.
const ADDED_PAGES: readonly (readonly [page: string, parent: string])[] = [['/apps/runner-pool', '/apps']];

const ALL_PATHS = [...FROZEN_PAGES, ...FROZEN_PAGES.filter((p) => p !== '/').map((p) => `${p}/`), '/settings/accountsx', '/not-a-page'];


// Each role's shell, landing and refused paths at 496f2170, captured from
// main's access.ts over the pages, their trailing-slash variants,
// /settings/accountsx and /not-a-page, before any code changed. Every
// other path in that set was allowed.
const FROZEN: Record<Role, { shell: string; landing: string; refused: string[] }> = {
  admin: {
    shell: 'console',
    landing: '/',
    refused: [],
  },
  operator: {
    shell: 'console',
    landing: '/',
    refused: [
      '/settings/accounts',
      '/settings/accounts/',
      '/settings/accounts/activity',
      '/settings/accounts/activity/',
      '/settings/accounts/apps',
      '/settings/accounts/apps/',
      '/settings/accounts/claims',
      '/settings/accounts/claims/',
      '/settings/accounts/groups',
      '/settings/accounts/groups/',
      '/settings/accounts/radius',
      '/settings/accounts/radius/',
      '/settings/accounts/roles',
      '/settings/accounts/roles/',
      '/settings/accounts/sign-in',
      '/settings/accounts/sign-in/',
    ],
  },
  viewer: {
    shell: 'console',
    landing: '/',
    refused: [
      '/settings/accounts',
      '/settings/accounts/',
      '/settings/accounts/activity',
      '/settings/accounts/activity/',
      '/settings/accounts/apps',
      '/settings/accounts/apps/',
      '/settings/accounts/claims',
      '/settings/accounts/claims/',
      '/settings/accounts/groups',
      '/settings/accounts/groups/',
      '/settings/accounts/radius',
      '/settings/accounts/radius/',
      '/settings/accounts/roles',
      '/settings/accounts/roles/',
      '/settings/accounts/sign-in',
      '/settings/accounts/sign-in/',
    ],
  },
  none: { shell: 'account', landing: '/profile', refused: ALL_PATHS.filter((p) => p !== '/profile') },
};

const ROLE_OPS: Record<Role, unknown> = { admin: ADMIN_OPS, operator: OPERATOR_OPS, viewer: VIEWER_OPS, none: NONE_OPS };

/** Every (authed) page.tsx under dir, as its URL path. */
function pagePaths(dir: string, url = ''): string[] {
  const out: string[] = [];
  for (const e of readdirSync(dir, { withFileTypes: true })) {
    if (e.isDirectory()) out.push(...pagePaths(path.join(dir, e.name), `${url}/${e.name}`));
    else if (e.name === 'page.tsx') out.push(url || '/');
  }
  return out.sort();
}

/** The pages no ROUTE_NEEDS prefix matches. */
function pagesWithoutNeed(pages: readonly string[]): string[] {
  return pages.filter((p) => routeNeed(p) === undefined);
}

describe('TC-1285-22 landing, shell and pages answer as at 496f2170', () => {
  test('the pages are the frozen 32 and #1032\'s APPS, and every one has a need', () => {
    const pages = pagePaths(path.join(UI_ROOT, 'app', '(authed)'));
    assert.deepEqual(pages, [...FROZEN_PAGES, ...ADDED_PAGES.map(([p]) => p)].sort());
    assert.deepEqual(pagesWithoutNeed(pages), []);
    for (const [page, parent] of ADDED_PAGES) assert.equal(routeNeed(page), routeNeed(parent), page);
  });

  test('a fixture page with no matching prefix fails the check', () => {
    assert.deepEqual(pagesWithoutNeed([...FROZEN_PAGES, '/fixture-page']), ['/fixture-page']);
  });

  for (const role of ['admin', 'operator', 'viewer', 'none'] as const) {
    test(role, async () => {
      const m = me(ROLE_OPS[role]);
      const want = FROZEN[role];
      assert.equal(shellFor(m), want.shell, 'shell');
      assert.equal(await landingFor(m, async () => true), want.landing, 'landing');
      const mismatches: string[] = [];
      for (const p of ALL_PATHS) {
        // /not-a-page is the one intended difference: refused for every role.
        const allowed = p === '/not-a-page' ? false : !want.refused.includes(p);
        if (routeAllowed(m, p) !== allowed) mismatches.push(`${p}: ${routeAllowed(m, p)}, want ${allowed}`);
      }
      assert.deepEqual(mismatches, []);
    });
  }

  test('/not-a-page was allowed for the console roles at 496f2170, and is refused now', () => {
    for (const role of ['admin', 'operator', 'viewer'] as const) {
      assert.equal(FROZEN[role].refused.includes('/not-a-page'), false, role);
      assert.equal(routeAllowed(me(ROLE_OPS[role]), '/not-a-page'), false, role);
    }
  });
});

describe('TC-1285-23 the banner and the offer read one operation each', () => {
  test('a me holding only setup.complete has the banner; only setup.install_report has not', () => {
    const incomplete = { completed: false };
    assert.equal(firstRunBannerShown(me(opsNamed('setup.complete')), incomplete, '/'), true);
    assert.equal(firstRunBannerShown(me(opsNamed('setup.install_report')), incomplete, '/'), false);
    assert.equal(holds(me(opsNamed('setup.install_report')), 'setup.install_report'), true);
    assert.equal(holds(me(opsNamed('setup.complete')), 'setup.install_report'), false);
  });
});
