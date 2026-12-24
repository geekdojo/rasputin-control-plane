const BASE = process.env.NEXT_PUBLIC_API_BASE ?? '';

/**
 * The signed-in person (GET /api/auth/me): their account's subject, sign-in
 * name and console roles. operations is what the session may do, each by
 * number and name (geekdojo/geekdojo-brain#1285), the console's only
 * rendering input (lib/access.ts reads it, failing closed on a malformed
 * value). roleNames is each role held, by id and name, built-in first
 * (geekdojo/geekdojo-brain#1290): the top bar's badge and Profile's role
 * line, display only; nothing decides access from it.
 * preUpdate is set only for a session from before the sign-in update
 * (geekdojo/geekdojo-brain#1005); needsPassword says its account has not
 * chosen its first password yet. appAccess is the account's app access
 * (geekdojo/geekdojo-brain#319): none, user or admin; absent while the
 * identity service is not ready or its read failed, so absent never means
 * none. session is the session's kind: account for a self-only session at
 * the app door ("Your account").
 */
export interface CurrentUser {
  sub: string;
  name: string;
  roles: string[];
  operations: { no: number; name: string }[];
  roleNames: { id: string; name: string }[];
  preUpdate?: { needsPassword: boolean };
  appAccess?: 'none' | 'user' | 'admin';
  session?: 'console' | 'account';
}

/**
 * GET /api/auth/status: whether the cluster is at first run (no first
 * administrator claimed and no pre-update operator: firstRun, which offers
 * CREATE THE FIRST ACCOUNT and a restore), whether a sign-in can start now,
 * and the signed-in person when there is one. It never reports how many
 * accounts exist.
 *
 * While the console sign-in is installed it also says whether this page was
 * reached at an address sign-in can't use (wrongHost), the address to use
 * instead (signInAt), and whether the sign-in name is published on the
 * network (signInNameUp) (geekdojo/geekdojo-brain#1023). lib/login.ts picks
 * /login's state from them.
 */
export interface AuthStatus {
  firstRun: boolean;
  ready: boolean;
  user?: CurrentUser;
  wrongHost?: boolean;
  signInAt?: string;
  signInNameUp?: boolean;
}

async function jsonFetch<T>(input: string, init?: RequestInit): Promise<T> {
  const res = await fetch(`${BASE}${input}`, {
    credentials: 'include',
    ...init,
  });
  if (!res.ok) {
    let detail = '';
    try {
      const body = await res.json();
      if (body?.error) detail = `: ${body.error}`;
    } catch {
      // ignore
    }
    const err: AuthError = new Error(`${input} → ${res.status}${detail}`);
    err.status = res.status;
    throw err;
  }
  return (await res.json()) as T;
}

export interface AuthError extends Error {
  status?: number;
}

export function getStatus(): Promise<AuthStatus> {
  return jsonFetch<AuthStatus>('/api/auth/status');
}

export async function getMe(): Promise<CurrentUser | null> {
  try {
    return await jsonFetch<CurrentUser>('/api/auth/me');
  } catch (e) {
    const err = e as AuthError;
    if (err.status === 401) return null;
    throw e;
  }
}

export async function logout(): Promise<void> {
  await fetch(`${BASE}/api/auth/logout`, {
    method: 'POST',
    credentials: 'include',
  });
}
