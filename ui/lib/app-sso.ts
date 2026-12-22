import type { App } from './types';
import { jsonFetch } from './api';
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

/** The switch's state as a short phrase beside it. */
export function ssoSwitchLabel(on: boolean): string {
  return on ? 'Signs in with Rasputin accounts' : 'Uses its own login';
}
