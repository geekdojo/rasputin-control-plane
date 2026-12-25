import { useMemo } from 'react';
import type { PageTab } from '../kit';
import { settingsHref } from '../settings/routes';
import { settingsTabsFor } from '../../lib/access';
import { useMe } from '../../lib/me-context';
import { useRadiusOn } from './radiusState';

// The ACCOUNTS tab's sub-tabs (geekdojo/geekdojo-brain#1021, ui.md §2.1):
// PEOPLE at the tab's own route, then ROLES, GROUPS, CLAIMS, SIGN-IN
// POLICY, ACTIVITY and APPS (geekdojo/geekdojo-brain#1032) beneath it. Each href is built from settingsHref, so it can only
// sit under the Settings tab that exists.

const ACCOUNTS = settingsHref('accounts');

export const ACCOUNTS_TABS: PageTab[] = [
  { label: 'PEOPLE', href: ACCOUNTS },
  { label: 'ROLES', href: `${ACCOUNTS}/roles` },
  { label: 'GROUPS', href: `${ACCOUNTS}/groups` },
  { label: 'CLAIMS', href: `${ACCOUNTS}/claims` },
  { label: 'SIGN-IN POLICY', href: `${ACCOUNTS}/sign-in` },
  { label: 'ACTIVITY', href: `${ACCOUNTS}/activity` },
  { label: 'APPS', href: `${ACCOUNTS}/apps` },
];

/** The RADIUS tab's route (geekdojo/geekdojo-brain#1047). */
export const RADIUS_TAB: PageTab = { label: 'RADIUS', href: `${ACCOUNTS}/radius` };

/**
 * The sub-tabs as the Accounts layout draws them: ACCOUNTS_TABS, and RADIUS
 * while the shared RADIUS state reads it enabled, each only when the
 * signed-in person may open it (settingsTabsFor, geekdojo/geekdojo-brain#1290).
 * A failed or missing read shows no RADIUS tab.
 */
export function useAccountsTabs(): PageTab[] {
  const on = useRadiusOn();
  const me = useMe();
  return useMemo(() => settingsTabsFor(me, on ? [...ACCOUNTS_TABS, RADIUS_TAB] : ACCOUNTS_TABS), [on, me]);
}
