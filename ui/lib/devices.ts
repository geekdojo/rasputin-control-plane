// A person's own private-network devices (geekdojo/geekdojo-brain#1036,
// Identity 8.2): those that joined by signing in. Profile and "Your account"
// read and remove the caller's own under /api/me, which names no account;
// the person drawer reads and removes one person's. A removal answers as an
// account change does (lib/accounts.ts postChange). How to add a device,
// with the app's name and its commands, is the api's: no page holds a copy.

import { postChange, type ChangeAnswer } from './accounts';
import { jsonFetch } from './api';
import { timeAgo } from './time';

/** One device. signedOut: it has to sign in again before it can be used. */
export interface PersonDevice {
  id: string;
  name: string;
  online: boolean;
  /** RFC 3339; absent when it was never seen. */
  lastSeen?: string;
  signedOut: boolean;
}

/** GET /api/mesh/client: the app to install, the address it joins at, and its commands. */
export interface MeshClientApp {
  name: string;
  install: string;
  server: string;
  signIn: { windows: string; mac: string };
}

const seg = encodeURIComponent;
const token = (stateToken?: string) => (stateToken ? { stateToken } : {});
const list = async (path: string) => (await jsonFetch<PersonDevice[] | null>(path)) ?? [];

export const listMyDevices = () => list('/api/me/devices');
export const listPersonDevices = (accountId: string) => list(`/api/accounts/${seg(accountId)}/devices`);
export const getMeshClient = () => jsonFetch<MeshClientApp>('/api/mesh/client');

export const removeMyDevice = (id: string, stateToken?: string): Promise<ChangeAnswer> =>
  postChange(`/api/me/devices/${seg(id)}`, token(stateToken), 'DELETE');
export const removePersonDevice = (accountId: string, id: string, stateToken?: string): Promise<ChangeAnswer> =>
  postChange(`/api/accounts/${seg(accountId)}/devices/${seg(id)}`, token(stateToken), 'DELETE');

export const SIGNED_OUT = 'Signed out. Sign in on it again to use it.';
/** A list the api could not answer, when it sent no sentence of its own. */
export const DEVICES_UNREAD = "The devices can't be read right now. Try again in a moment.";

/** A device's state, in words. */
export function deviceState(d: PersonDevice): string {
  if (d.signedOut) return SIGNED_OUT;
  if (d.online) return 'online';
  return d.lastSeen ? `last seen ${timeAgo(d.lastSeen)}` : 'offline';
}
