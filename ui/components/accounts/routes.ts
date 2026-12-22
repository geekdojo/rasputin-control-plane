import type { PageTab } from '../kit';
import { settingsHref } from '../settings/routes';

// The ACCOUNTS tab's sub-tabs (geekdojo/geekdojo-brain#1021, ui.md §2.1):
// PEOPLE at the tab's own route, then ROLES, GROUPS, CLAIMS and SIGN-IN
// POLICY beneath it. Each href is built from settingsHref, so it can only
// sit under the Settings tab that exists.

const ACCOUNTS = settingsHref('accounts');

export const ACCOUNTS_TABS: PageTab[] = [
  { label: 'PEOPLE', href: ACCOUNTS },
  { label: 'ROLES', href: `${ACCOUNTS}/roles` },
  { label: 'GROUPS', href: `${ACCOUNTS}/groups` },
  { label: 'CLAIMS', href: `${ACCOUNTS}/claims` },
  { label: 'SIGN-IN POLICY', href: `${ACCOUNTS}/sign-in` },
  { label: 'ACTIVITY', href: `${ACCOUNTS}/activity` },
];
