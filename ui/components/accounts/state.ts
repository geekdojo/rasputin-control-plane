// The Accounts page's words over the api's facts (ui.md §2.2, plan R1). The
// api returns facts; the words are the page's. Pure, so they are tested
// without rendering.

import type { PersonRow } from '../../lib/accounts';
import { timeAgo } from '../../lib/time';

export type PersonState =
  | 'OK'
  | 'LOCKED'
  | 'TURNED OFF'
  | 'WAITING FOR ACCESS'
  | 'ROLE STARTS AT NEXT SIGN-IN'
  | 'CODES RUNNING LOW';

/** The one STATE word a row shows, the most pressing first. */
export function personState(p: PersonRow): PersonState {
  if (!p.enabled) return 'TURNED OFF';
  if (p.waiting) return 'WAITING FOR ACCESS';
  if (p.locked) return 'LOCKED';
  if (p.designated) return 'ROLE STARTS AT NEXT SIGN-IN';
  if (p.codesLow) return 'CODES RUNNING LOW';
  return 'OK';
}

/** The name a sentence uses for a person: their display name, else their sign-in name. */
export function personName(p: PersonRow): string {
  return p.displayName || p.username;
}

export const ROLE_WORD: Record<string, string> = { admin: 'ADMIN', operator: 'OPERATOR', viewer: 'VIEWER' };
export const APPS_WORD: Record<string, string> = { admin: 'ADMINISTRATOR', user: 'USER' };
const SIGN_IN_WORD: Record<string, string> = {
  password: 'PASSWORD',
  passkey: 'PASSKEY',
  otp: 'AUTHENTICATOR APP',
  recovery_codes: 'RECOVERY CODES',
};

export function roleWord(role: string): string {
  return ROLE_WORD[role] ?? '-';
}

export function appsWord(level: string): string {
  return APPS_WORD[level] ?? 'NONE';
}

export function signInWords(kinds: string[] | null): string {
  const words = (kinds ?? []).map((k) => SIGN_IN_WORD[k] ?? k.toUpperCase());
  return words.length ? words.join('+') : 'NONE';
}

/**
 * LAST SIGN-IN. 0 means the identity service holds no sign-in for the person:
 * it keeps sign-in events for 30 days, so the person either never signed in or
 * last did so more than 30 days ago. It never reads "never" (F-1020-16).
 */
export const NO_RECENT_SIGN_IN = 'NONE IN 30 DAYS';

export function lastSignInWords(ms: number, now: number = Date.now()): string {
  if (!ms) return NO_RECENT_SIGN_IN;
  return timeAgo(new Date(ms).toISOString(), now);
}

/** Whether a choice gives a privileged role: operator, admin, or app administrator. */
export function isPrivileged(role: string, apps: string): boolean {
  return role === 'admin' || role === 'operator' || apps === 'admin';
}

/**
 * The guard's sentence for a privileged role given to a person whose setup is
 * pending (roleguard.go's designation sentence).
 */
export function startsAfterSetup(p: PersonRow): string {
  return `This role starts after ${personName(p)} finishes setting up their account at the next sign-in.`;
}

/** "A", "A and B", "A, B and C". */
export function listWords(names: string[]): string {
  if (names.length <= 1) return names.join('');
  return `${names.slice(0, -1).join(', ')} and ${names[names.length - 1]}`;
}

/** C12: the apps that won't sign the person in until their address is confirmed. */
export function emailAppsSentence(apps: string[], p: PersonRow): string | null {
  if (!apps.length) return null;
  const name = personName(p);
  return `${listWords(apps)} won't sign ${name} in until ${name}'s email address is confirmed.`;
}

/**
 * The strip's word for each identity-service state the api can return
 * (api/internal/identitystate/state.go's State constants, and "unknown" when
 * the state could not be read). Fixed copy, never the api's slug: a slug can
 * carry an engine word (F-1020-24). An unrecognised value reads NOT READY,
 * the api's own fallback sentence.
 */
export const IDENTITY_WORD: Record<string, string> = {
  ready: 'READY',
  starting: 'STARTING',
  upgrading: 'UPGRADING',
  paused: 'PAUSED',
  'database-down': 'DATABASE DOWN',
  held: 'HELD',
  'out-of-memory': 'OUT OF MEMORY',
  failed: 'FAILED',
  unreachable: 'UNREACHABLE',
  blank: 'DATA MISSING',
  'apps-paused': 'APPS PAUSED',
  'history-behind': 'HISTORY BEHIND',
  'features-mismatch': 'FEATURES MISMATCH',
  'features-unchecked': 'FEATURES UNCHECKED',
  'realm-unchecked': 'DATA UNCHECKED',
  unknown: 'UNKNOWN',
};

export const IDENTITY_FALLBACK = 'NOT READY';

export function identityWord(state: string): string {
  return Object.hasOwn(IDENTITY_WORD, state) ? IDENTITY_WORD[state] : IDENTITY_FALLBACK;
}
