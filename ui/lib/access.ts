// What the console shows a person, decided only from the operations
// GET /api/auth/me returns (geekdojo/geekdojo-brain#1022, #1285; ui.md §7).
// The UI hides and the api decides (SEC-AUTHZ): nothing here grants
// anything, and every rule fails closed (ERR-CLOSED). An operations value
// that is missing or not an array, and every entry that is not one of the
// api's live operations exactly, name and number, count as none; a missing
// me renders no shell at all.
//
// Pure functions over their arguments: no React, no fetch, no clock.

import type { CurrentUser } from './auth';
import { OPERATIONS, type OperationName } from './operations.gen';

export type { OperationName } from './operations.gen';

/** The me the rules read: a CurrentUser, or nothing when there is none. */
export type Me = CurrentUser | null | undefined;

function isOperationName(name: string): name is OperationName {
  return Object.prototype.hasOwnProperty.call(OPERATIONS, name);
}

/**
 * me's known operations: each {no, name} entry whose name is a live
 * operation and whose number is that operation's, once. None for a missing
 * me or a malformed list.
 */
export function operationsOf(me: Me): ReadonlySet<OperationName> {
  const raw: unknown = (me as { operations?: unknown } | null | undefined)?.operations;
  const out = new Set<OperationName>();
  if (!Array.isArray(raw)) return out;
  for (const e of raw as unknown[]) {
    if (typeof e !== 'object' || e === null) continue;
    const { no, name } = e as { no?: unknown; name?: unknown };
    if (typeof no !== 'number' || typeof name !== 'string' || !isOperationName(name)) continue;
    if (OPERATIONS[name].no === no) out.add(name);
  }
  return out;
}

/** True when me holds op. */
export function holds(me: Me, op: OperationName): boolean {
  return operationsOf(me).has(op);
}

/** True when me holds any read the console counts as viewing. */
function views(me: Me): boolean {
  for (const op of operationsOf(me)) if (OPERATIONS[op].read) return true;
  return false;
}

/**
 * The shell me renders in: none without a me (no shell, only LOADING…), the
 * console with any read-flag operation, and the account shell (Profile
 * only) otherwise.
 */
export type Shell = 'none' | 'console' | 'account';

export function shellFor(me: Me): Shell {
  if (!me) return 'none';
  return views(me) ? 'console' : 'account';
}

/**
 * Profile, a top-nav page of its own (geekdojo/geekdojo-brain#319): the one
 * page the account shell renders. Settings holds only Rasputin's settings.
 */
export const PROFILE_PATH = '/profile';

/** Profile's REQUIRE A SECOND STEP section, and a link to it (geekdojo/geekdojo-brain#1021). */
export const REQUIRE_SECOND_STEP_ID = 'require-second-step';
export const REQUIRE_SECOND_STEP_HREF = `${PROFILE_PATH}#${REQUIRE_SECOND_STEP_ID}`;

/** The ACCOUNTS tab (components/settings/routes.ts). */
const ACCOUNTS_PATH = '/settings/accounts';

// What each page needs, matched by the longest prefix on a path-segment
// boundary. A path no prefix matches is refused: a page added without an
// entry renders NoAccess until it has one.
export const ROUTE_NEEDS: ReadonlyArray<readonly [string, OperationName]> = [
  ['/', 'nodes.read'],
  ['/alerts', 'alerts.read'],
  ['/app-catalog', 'catalog.read'],
  ['/apps', 'apps.read'],
  ['/console', 'bmc.read'],
  ['/firewall', 'firewall.read'],
  ['/mesh', 'mesh.read'],
  ['/metrics', 'metrics.read'],
  [PROFILE_PATH, 'me.read'],
  ['/settings', 'settings.read'],
  ['/settings/cluster', 'settings.read'],
  ['/settings/node-access', 'settings.read'],
  ['/setup', 'settings.read'],
  [ACCOUNTS_PATH, 'accounts.read'],
  // Each Accounts sub-tab that reads more than the people gates on its own
  // read (geekdojo/geekdojo-brain#1290).
  [`${ACCOUNTS_PATH}/roles`, 'accounts.read_roles'],
  [`${ACCOUNTS_PATH}/activity`, 'audit.read'],
  [`${ACCOUNTS_PATH}/apps`, 'identity.clients.read'],
  ['/storage', 'backup.read'],
  ['/tasks', 'jobs.read'],
  ['/updates', 'updates.read'],
];

/** The operation path needs; undefined when no page prefix matches it. */
export function routeNeed(path: string): OperationName | undefined {
  let best: readonly [string, OperationName] | undefined;
  for (const entry of ROUTE_NEEDS) {
    const [prefix] = entry;
    const matches = prefix === '/' ? path === '/' : path === prefix || path.startsWith(`${prefix}/`);
    if (matches && (!best || prefix.length > best[0].length)) best = entry;
  }
  return best?.[1];
}

/**
 * True when me may see path. The account shell renders only PROFILE, and
 * only with me.read; the console shell renders what the path needs, and
 * nothing for a path no page prefix matches.
 */
export function routeAllowed(me: Me, path: string): boolean {
  switch (shellFor(me)) {
    case 'console': {
      const need = routeNeed(path);
      return need !== undefined && holds(me, need);
    }
    case 'account':
      return path === PROFILE_PATH && holds(me, 'me.read');
    default:
      return false;
  }
}

/**
 * True when me sees the ACCOUNTS (n) badge and the Settings dot (ui.md §1.3):
 * exactly when me may open the ACCOUNTS tab, so the two never drift apart.
 * It is also what GET /api/accounts/waiting and /ws/accounts need
 * (accounts.read).
 */
export function waitingShown(me: Me): boolean {
  return routeAllowed(me, ACCOUNTS_PATH);
}

/** The tabs me may open, in their order. */
export function settingsTabsFor<T extends { href: string }>(me: Me, tabs: readonly T[]): T[] {
  return tabs.filter((t) => routeAllowed(me, t.href));
}

/**
 * True when the first-run banner shows: setup is known and incomplete, the
 * page is not the setup page itself, and me holds setup.complete.
 */
export function firstRunBannerShown(me: Me, setup: { completed: boolean } | null | undefined, path: string): boolean {
  return holds(me, 'setup.complete') && !!setup && !setup.completed && path !== '/setup';
}

/**
 * Where sign-in lands me: PROFILE without a read-flag operation, so a new
 * account never reads the setup state; otherwise / when setup is complete and /setup when
 * it is not. setupCompleted is read only when needed.
 */
export async function landingFor(me: Me, setupCompleted: () => Promise<boolean>): Promise<string> {
  if (!views(me)) return PROFILE_PATH;
  return (await setupCompleted()) ? '/' : '/setup';
}

/**
 * The role names a me value carries, in its order: each roleNames entry
 * with a string id and a non-empty string name. A missing or malformed
 * list is none. Display only (geekdojo/geekdojo-brain#1290): no rule here
 * reads it.
 */
export function roleNamesOf(roleNames: unknown): { id: string; name: string }[] | null {
  if (!Array.isArray(roleNames)) return null;
  const out: { id: string; name: string }[] = [];
  for (const e of roleNames as unknown[]) {
    if (typeof e !== 'object' || e === null) return null;
    const { id, name } = e as { id?: unknown; name?: unknown };
    if (typeof id !== 'string' || typeof name !== 'string' || !name) return null;
    out.push({ id, name });
  }
  return out;
}

/**
 * True when a and b render the same: the same known operations, role
 * names, name and app access. A re-read me that changed none of them
 * replaces nothing; a renamed role changes the badge, and a change of app
 * access swaps Profile's banner.
 */
export function sameAccess(a: Me, b: Me): boolean {
  if (!a || !b) return !a && !b;
  const ca = operationsOf(a);
  const cb = operationsOf(b);
  return (
    a.name === b.name &&
    JSON.stringify(roleNamesOf(a.roleNames)) === JSON.stringify(roleNamesOf(b.roleNames)) &&
    (a.appAccess ?? null) === (b.appAccess ?? null) &&
    ca.size === cb.size &&
    [...ca].every((c) => cb.has(c))
  );
}

/**
 * The top bar's role badge: the first role's name, then " +N" for the
 * others the list names; null for none or a malformed list.
 */
export function roleBadge(roleNames: unknown): string | null {
  const names = roleNamesOf(roleNames);
  if (!names || names.length === 0) return null;
  const first = names[0].name.toUpperCase();
  return names.length > 1 ? `${first} +${names.length - 1}` : first;
}
