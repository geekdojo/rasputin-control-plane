// The sign-in activity read (geekdojo/geekdojo-brain#323): the audit record's
// session-event classes, through the two history routes with view=sessions,
// so the api pages over those records alone and a page is never empty while
// older ones remain. GET /api/audit-records needs iam; GET
// /api/me/audit-records is the caller's own (self).

import { jsonFetch } from './api';
import type { Method } from './profile';

/** The 11 session-event classes, as the api names them. */
export type ActivityClass =
  | 'signin'
  | 'signin-failed'
  | 'signout'
  | 'account-created'
  | 'credential-added'
  | 'credential-removed'
  | 'password-changed'
  | 'credential-failed'
  | 'account-locked'
  | 'session-ended'
  | 'identity-change';

/** One record as the read routes answer it, with its names resolved now. */
export interface ActivityRecord {
  seq: number;
  id: string;
  /** RFC 3339. */
  at: string;
  class: ActivityClass | string;
  outcome: string;
  /** An account id, "system", or "" for a change Rasputin did not make. */
  actor: string;
  subject?: string;
  ref?: string;
  /** The address; absent when the route blanked it. */
  source?: string;
  sourceClass?: 'home' | 'private' | 'control-plane' | string;
  /** credentialType is the sign-in method's kind (Method). */
  detail?: { credentialType?: Method | string; error?: string };
  actorName?: string;
  actorRemoved?: boolean;
  subjectName?: string;
  subjectRemoved?: boolean;
}

/** One page, newest first; next is the before of the page after it. */
export interface ActivityPage {
  records: ActivityRecord[];
  next?: number;
}

/** Page size: the routes' own default. */
export const ACTIVITY_LIMIT = 50;

/** Reads one page: everyone's (iam), or own, before seq `before` when set. */
export function getActivity(own: boolean, before?: number): Promise<ActivityPage> {
  const route = own ? '/api/me/audit-records' : '/api/audit-records';
  const before_ = before ? `&before=${before}` : '';
  return jsonFetch<ActivityPage>(`${route}?view=sessions&limit=${ACTIVITY_LIMIT}${before_}`);
}
