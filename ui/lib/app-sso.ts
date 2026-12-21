import type { App } from './types';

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
