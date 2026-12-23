import type { App } from './types';
import { createJob, jsonFetch } from './api';
import { postChange, type ChangeAnswer } from './accounts';

// ssoLanNote is the drawer's note for an app that signs people in with the
// cluster's account from one configured address (sso.urls "single",
// geekdojo/geekdojo-brain#1026). Its sign-in address is its private-network
// name, so on a LAN-exposed app sign-in works only from the private network.
// It returns null for every other app: one that builds its addresses from the
// request, one that is not exposed on the LAN, and one without sign-in.
export function ssoLanNote(app: Pick<App, 'sso' | 'exposeLan'>): string | null {
  if (app.sso?.urls !== 'single' || !app.exposeLan) return null;
  return 'People can sign in to this app only from your private network, because its sign-in uses its private-network address.';
}

// ---- The drawer's sign-in switch (geekdojo/geekdojo-brain#1027) -------------

/** GET /api/apps/{id}/sso: an app's sign-in. It never carries a secret. */
export interface AppSSOState {
  on: boolean;
  /** env: the settings reach the app through its compose; manual: its owner pastes them in. */
  delivery: string;
  /** confidential, public or owner-secret. */
  client: string;
  /** The app door's issuer, '' while the cluster's sign-in addresses are off. */
  issuer: string;
  clientId: string;
  /**
   * The administrators-first window of an app whose first user becomes its
   * administrator (geekdojo/geekdojo-brain#1028): open until an app
   * administrator has signed in once, then closed. Absent for other apps.
   */
  adminsFirst?: 'open' | 'closed';
  /** What signing a person out does to this app's own session (geekdojo/geekdojo-brain#1029). */
  signOut: SignOut;
}

/**
 * An app's declared sign-out, as the api serves it
 * (geekdojo/geekdojo-brain#1029). lines are the sentences to show, verbatim:
 * the page writes none of its own.
 */
export interface SignOut {
  /** now: told at once; next_refresh: at its next refresh; own_session: it keeps its own session. */
  reach: 'now' | 'next_refresh' | 'own_session';
  lines: string[];
}

/** GET /api/me/apps: one app the caller signs in to with their Rasputin account. */
export interface MyApp {
  name: string;
  signOut: SignOut;
}

/** The apps the caller signs in to, for Profile's and Your account's APPS block. */
export async function fetchMyApps(): Promise<MyApp[]> {
  return (await jsonFetch<MyApp[] | null>('/api/me/apps')) ?? [];
}

export function ssoPath(appId: string): string {
  return `/api/apps/${encodeURIComponent(appId)}/sso`;
}

export function getAppSSO(appId: string): Promise<AppSSOState> {
  return jsonFetch<AppSSOState>(ssoPath(appId));
}

/**
 * POST /api/apps/{id}/sso. Turning sign-in on answers a confirmation first
 * (409 confirm_needed); sending its token again starts the app.sso job.
 */
export function setAppSSO(appId: string, on: boolean, stateToken?: string): Promise<ChangeAnswer> {
  return postChange(ssoPath(appId), { on, ...(stateToken ? { stateToken } : {}) });
}

/**
 * The values a manual app's owner pastes into the app: its issuer and
 * client ID. null for an app whose settings reach it through its compose.
 */
export function ownerValues(s: AppSSOState): { issuer: string; clientId: string } | null {
  return s.delivery === 'manual' ? { issuer: s.issuer, clientId: s.clientId } : null;
}

/** The line an owner-secret app's owner reads: where its secret goes. */
export function ownerSecretLine(s: AppSSOState): string | null {
  if (s.client !== 'owner-secret') return null;
  return "Type one sign-in secret of your choosing into this app's own sign-in settings, and the same value into its sign-in secret field under SECRETS.";
}

// ---- The administrators-first window (geekdojo/geekdojo-brain#1028) ---------

/** The job kind that reopens an app's administrators-first window. */
export const REOPEN_WINDOW_KIND = 'app.sso_reopen_window';

/** The drawer's line while the window is open. */
export const WINDOW_OPEN_LINE =
  'Sign in to it first: until an app administrator has signed in once, only app administrators can.';

/** The line beside the reopen button while the window is closed. */
export const WINDOW_REOPEN_LINE = "Use this if the app didn't make its first administrator.";

/** Submits app.sso_reopen_window for the app, and returns the job's id. */
export async function reopenAdminsFirst(appId: string): Promise<string> {
  const job = await createJob(REOPEN_WINDOW_KIND, { appId });
  return job.id;
}

/** The switch's state as a short phrase beside it. */
export function ssoSwitchLabel(on: boolean): string {
  return on ? 'Signs in with Rasputin accounts' : 'Uses its own login';
}
