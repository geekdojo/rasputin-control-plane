// What the console shows a person, decided only from the capabilities
// GET /api/auth/me returns (geekdojo/geekdojo-brain#1022; ui.md §7). The UI
// hides and the api decides (SEC-AUTHZ): nothing here grants anything, and
// every rule fails closed (ERR-CLOSED). A capabilities value that is missing
// or not an array, and every string that is not one of the api's names
// exactly, count as none; a missing me renders no shell at all.
//
// Pure functions over their arguments: no React, no fetch, no clock.

import type { CurrentUser } from './auth';

/** The api's capability names (api/internal/authz/capability.go), exactly. */
export const CAPABILITIES = [
  'view',
  'apps',
  'apps.host',
  'updates',
  'secrets',
  'nodes',
  'firewall',
  'mesh',
  'bmc',
  'iam',
  'system',
  'self',
  'repair',
] as const;

export type Capability = (typeof CAPABILITIES)[number];

/** The me the rules read: a CurrentUser, or nothing when there is none. */
export type Me = CurrentUser | null | undefined;

const KNOWN: ReadonlySet<string> = new Set(CAPABILITIES);

/** me's known capabilities; none for a missing me or a malformed list. */
export function capabilitiesOf(me: Me): ReadonlySet<Capability> {
  const raw: unknown = me?.capabilities;
  if (!Array.isArray(raw)) return new Set();
  return new Set(raw.filter((c): c is Capability => typeof c === 'string' && KNOWN.has(c)));
}

/** True when me holds cap. */
export function has(me: Me, cap: Capability): boolean {
  return capabilitiesOf(me).has(cap);
}

/**
 * The shell me renders in: none without a me (no shell, only LOADING…), the
 * console with view, and the account shell (Profile only) otherwise.
 */
export type Shell = 'none' | 'console' | 'account';

export function shellFor(me: Me): Shell {
  if (!me) return 'none';
  return has(me, 'view') ? 'console' : 'account';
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

// What each route needs, matched by the longest prefix on a path-segment
// boundary. Every path not listed needs view.
const ROUTE_NEEDS: ReadonlyArray<readonly [string, Capability]> = [
  [ACCOUNTS_PATH, 'iam'],
  ['/settings/cluster', 'view'],
  ['/settings/node-access', 'view'],
  [PROFILE_PATH, 'self'],
];

/** The capability path needs. */
export function routeNeed(path: string): Capability {
  let best: readonly [string, Capability] | undefined;
  for (const entry of ROUTE_NEEDS) {
    const [prefix] = entry;
    if ((path === prefix || path.startsWith(`${prefix}/`)) && (!best || prefix.length > best[0].length)) best = entry;
  }
  return best ? best[1] : 'view';
}

/**
 * True when me may see path. The account shell renders only PROFILE, and
 * only with self; the console shell renders what the path needs.
 */
export function routeAllowed(me: Me, path: string): boolean {
  switch (shellFor(me)) {
    case 'console':
      return has(me, routeNeed(path));
    case 'account':
      return path === PROFILE_PATH && has(me, 'self');
    default:
      return false;
  }
}

/**
 * True when me sees the ACCOUNTS (n) badge and the Settings dot (ui.md §1.3):
 * exactly when me may open the ACCOUNTS tab, so the two never drift apart.
 * It is also what GET /api/accounts/waiting and /ws/accounts need (iam).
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
 * page is not the setup page itself, and me holds system (§7: "banner needs
 * system").
 */
export function firstRunBannerShown(me: Me, setup: { completed: boolean } | null | undefined, path: string): boolean {
  return has(me, 'system') && !!setup && !setup.completed && path !== '/setup';
}

/**
 * Where sign-in lands me: PROFILE without view, so a new account never
 * reads the setup state; otherwise / when setup is complete and /setup when
 * it is not. setupCompleted is read only when needed.
 */
export async function landingFor(me: Me, setupCompleted: () => Promise<boolean>): Promise<string> {
  if (!has(me, 'view')) return PROFILE_PATH;
  return (await setupCompleted()) ? '/' : '/setup';
}

/**
 * True when a and b render the same: the same known capabilities, role,
 * name and app access. A re-read me that changed none of them replaces
 * nothing; a change of app access swaps Profile's banner.
 */
export function sameAccess(a: Me, b: Me): boolean {
  if (!a || !b) return !a && !b;
  const ca = capabilitiesOf(a);
  const cb = capabilitiesOf(b);
  return (
    a.name === b.name &&
    (a.role ?? null) === (b.role ?? null) &&
    (a.appAccess ?? null) === (b.appAccess ?? null) &&
    ca.size === cb.size &&
    [...ca].every((c) => cb.has(c))
  );
}

/** The top bar's role badge: ADMIN, OPERATOR or VIEWER; null for no role or an unknown one. */
export function roleBadge(role: unknown): string | null {
  switch (role) {
    case 'admin':
      return 'ADMIN';
    case 'operator':
      return 'OPERATOR';
    case 'viewer':
      return 'VIEWER';
    default:
      return null;
  }
}
