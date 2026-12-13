// Profile's client (geekdojo/geekdojo-brain#319, ui.md §3): the signed-in
// person's own account, sign-in methods and sessions. Every route is under
// /api/me and names no account: the api reads the caller's own session, and
// a credential is named only by the id the list gave. A change answers as an
// account change does (lib/accounts.ts postChange): a Job, a fresh sign-in
// to go to, a consequence sentence to confirm, or the setup it needs first.

import { postChange, type ChangeAnswer } from './accounts';
import { jsonFetch } from './api';

/**
 * GET /api/me: YOUR ACCOUNT, the setting, the clock fact and the browser
 * count. appDoor is "Your account" at the app door
 * (https://signin.<cid>.internal/account), null without a doors table.
 */
export interface ProfileAccount {
  name: string;
  displayName: string;
  email: string;
  requireMFA: boolean;
  clockSet: boolean;
  browsers: number;
  appDoor?: string | null;
}

/** The sign-in methods Profile lists, and the five a person can add. */
export type Method = 'password' | 'passkey' | 'security_key' | 'authenticator_app' | 'recovery_codes';

/**
 * One sign-in method (GET /api/me/credentials). where and usedAt are a
 * passkey's or security key's, absent when the history was not read; usedAt
 * is unix milliseconds of its newest sign-in. remaining and total are the
 * recovery codes', and low is set on them alone while they are running low on
 * an account that asks for a second step at every sign-in (the api decides
 * it, geekdojo/geekdojo-brain#330). removable and removeRefusal are the removal Job's own
 * rule: Profile never decides it.
 */
export interface ProfileCredential {
  id: string;
  kind: Method | string;
  label: string;
  createdAt: number;
  where?: 'home' | 'app' | 'unknown';
  usedAt?: number;
  remaining?: number;
  total?: number;
  low?: boolean;
  removable: boolean;
  removeRefusal?: string;
}

/** Profile's reads and changes, as the page hands them to its sections. */
export interface ProfileClient {
  getAccount: () => Promise<ProfileAccount>;
  listCredentials: () => Promise<ProfileCredential[]>;
  /** Starts adding method (or changing the password); with requireMFA the setup also turns the setting on. */
  addMethod: (method: Method, requireMFA?: boolean) => Promise<ChangeAnswer>;
  setDisplayName: (displayName: string) => Promise<ChangeAnswer>;
  renameCredential: (id: string, label: string) => Promise<ChangeAnswer>;
  removeCredential: (id: string, stateToken?: string) => Promise<ChangeAnswer>;
  setRequireMFA: (on: boolean, stateToken?: string) => Promise<ChangeAnswer>;
  endOtherSessions: () => Promise<ChangeAnswer>;
}

const token = (stateToken?: string) => (stateToken ? { stateToken } : {});
const credentialPath = (id: string) => `/api/me/credentials/${encodeURIComponent(id)}`;

/** The client over the api's /api/me routes. */
export const profileClient: ProfileClient = {
  getAccount: () => jsonFetch<ProfileAccount>('/api/me'),
  listCredentials: async () => (await jsonFetch<ProfileCredential[] | null>('/api/me/credentials')) ?? [],
  addMethod: (method, requireMFA) => postChange('/api/me/sign-in-methods', { method, ...(requireMFA ? { requireMFA: true } : {}) }),
  setDisplayName: (displayName) => postChange('/api/me', { displayName }, 'PATCH'),
  renameCredential: (id, label) => postChange(credentialPath(id), { label }, 'PATCH'),
  removeCredential: (id, stateToken) => postChange(credentialPath(id), token(stateToken), 'DELETE'),
  setRequireMFA: (on, stateToken) => postChange('/api/me/require-mfa', { on, ...token(stateToken) }, 'PUT'),
  endOtherSessions: () => postChange('/api/me/sessions/end-others', {}),
};
