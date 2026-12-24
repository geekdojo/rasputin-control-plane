// The answers Profile's api routes give in the DOM tests
// (geekdojo/geekdojo-brain#319): a stub over GET /api/me and
// GET /api/me/credentials, and the me the signed-in layout read.

import type { CurrentUser } from '../lib/auth';
import { NONE_OPS, VIEWER_OPS } from './me-fixtures';
import type { ProfileAccount, ProfileCredential } from '../lib/profile';
import { json, type Call, type Route } from './dom';

export const ACCOUNT: ProfileAccount = {
  name: 'maya',
  displayName: 'Maya R',
  email: 'maya@example.test',
  requireMFA: false,
  clockSet: true,
  browsers: 3,
};

const DAY = 86_400_000;
export const T0 = Date.UTC(2026, 10, 1);

export const PASSWORD: ProfileCredential = { id: 'pw-1', kind: 'password', label: '', createdAt: T0, removable: false };
export const HOME_KEY: ProfileCredential = {
  id: 'pk-home',
  kind: 'passkey',
  label: 'Work laptop',
  createdAt: T0,
  where: 'home',
  usedAt: T0 + DAY,
  removable: true,
};
export const APP_KEY: ProfileCredential = { id: 'pk-app', kind: 'passkey', label: 'Phone', createdAt: T0 + DAY, where: 'app', removable: true };
export const OLD_KEY: ProfileCredential = { id: 'pk-old', kind: 'passkey', label: 'Old', createdAt: T0, where: 'unknown', removable: true };
export const UNREAD_KEY: ProfileCredential = { id: 'pk-unread', kind: 'passkey', label: 'Unread', createdAt: T0, removable: true };
export const CODES: ProfileCredential = {
  id: 'rc-1',
  kind: 'recovery_codes',
  label: '',
  createdAt: T0,
  remaining: 7,
  total: 10,
  removable: true,
};

export const CREDENTIALS: ProfileCredential[] = [PASSWORD, HOME_KEY, APP_KEY, OLD_KEY, UNREAD_KEY, CODES];

export const ME_PROFILE: CurrentUser = {
  sub: 's-maya',
  name: 'maya',
  roles: ['viewer'],
  operations: VIEWER_OPS,
  roleNames: [{ id: 'viewer', name: 'Viewer' }],
  appAccess: 'user',
};

/** A role-less person's me at the app door, on an account session. */
export const ME_ACCOUNT: CurrentUser = {
  sub: 's-maya',
  name: 'maya',
  roles: [],
  operations: NONE_OPS,
  roleNames: [],
  appAccess: 'none',
  session: 'account',
};

/** "Your account" at the app door, as GET /api/me names it. */
export const APP_DOOR = 'https://signin.ci.internal/account';

/** The request path of a recorded call. */
export const pathOf = (c: Call) => new URL(c.url, 'http://localhost').pathname;

/**
 * Answers Profile's two reads from account() and credentials() at each call,
 * and its apps read with none, after trying over first.
 */
export function profileRoute(
  account: () => unknown = () => ACCOUNT,
  credentials: () => unknown = () => CREDENTIALS,
  over: Route = () => undefined,
): Route {
  return (c) => {
    const o = over(c);
    if (o) return o;
    if (c.method === 'GET' && pathOf(c) === '/api/me') return json(200, account());
    if (c.method === 'GET' && pathOf(c) === '/api/me/credentials') return json(200, credentials());
    // The apps the person signs in to (geekdojo/geekdojo-brain#1029): none,
    // so the APPS block is absent; TC-1029-33 answers it itself.
    if (c.method === 'GET' && pathOf(c) === '/api/me/apps') return json(200, []);
    return undefined;
  };
}
