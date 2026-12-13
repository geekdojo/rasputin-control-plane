// Where an alert drills through to (the Alerts page's links). It lives
// outside the page file because a Next page file can't export helpers for
// tests.

import { settingsHref } from '../components/settings/routes';
import type { Alert } from './types';

/**
 * The page an alert links to, or null for none. An account's alert opens the
 * person's drawer on the Accounts page, which names the person on read
 * (geekdojo/geekdojo-brain#330); an accounts alert with no id links nowhere.
 */
export function drillthroughPath(a: Alert): string | null {
  if (!a.relatedKind || !a.relatedId) {
    if (a.source === 'setup') return '/setup';
    return null;
  }
  switch (a.relatedKind) {
    case 'node':
      // The Nodes page reads ?select= to preselect a hex.
      return `/?select=${encodeURIComponent(a.relatedId)}`;
    case 'job':
      return `/tasks?id=${encodeURIComponent(a.relatedId)}`;
    case 'app':
      return `/apps?id=${encodeURIComponent(a.relatedId)}`;
    case 'accounts':
      return `${settingsHref('accounts')}?id=${encodeURIComponent(a.relatedId)}`;
    default:
      return null;
  }
}
