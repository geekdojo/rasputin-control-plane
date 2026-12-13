// What Profile's sections share.

import type { CurrentUser } from '../../lib/auth';
import type { ProfileAccount } from '../../lib/profile';

/**
 * Profile follows no Job: a change it sent as a Job shows CHANGE_SENT, and
 * the page re-reads on the /ws/me frame the change causes.
 */
export function noFollow(): void {}

/** The kinds that count as a second step (markers.IsSecondStep's types). */
export const SECOND_STEP_KINDS: readonly string[] = ['passkey', 'security_key', 'authenticator_app'];

/**
 * GET /api/me as #319's PR 3 answers it: appDoor is "Your account" at the
 * app door (https://signin.<cid>.internal/account), null without a doors
 * table.
 */
export type ProfileAccountView = ProfileAccount & { appDoor?: string | null };

/**
 * GET /api/auth/me as #319's PR 3 answers it: session is the session's kind,
 * account at the app door.
 */
export type AccountMe = CurrentUser & { session?: 'console' | 'account' };

/** Opens /ws/me: onChange on each frame and (re)connect; returns a close. */
export type Watch = (onChange: () => void) => () => void;
