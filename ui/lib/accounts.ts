// The Accounts page's client (geekdojo/geekdojo-brain#1020, ui.md §2.1-2.2).
// The reads are GET /api/accounts, /api/accounts/status, /api/accounts/waiting
// and /api/accounts/groups, and /ws/accounts says when to read them again.
// Every change goes to POST /api/accounts/jobs (one change, or a batch of
// changes that take no value) or to the reset-password route. A change answers
// a Job (202), a fresh sign-in to go to (200 {next}), or a consequence
// sentence to confirm (409 confirm_needed, with the state token the confirmed
// request carries back). Every request names a person by their opaque id
// only, never a name or an email.

import { apiFetch, ApiError, jsonFetch, openWS } from './api';

/** A recovery-codes credential's remaining and total count. */
export interface Codes {
  remaining: number;
  total: number;
}

/** What a designation gives once the person's setup finishes. */
export interface DesignatedRole {
  role?: string;
  /** Every designated console role, built-in and custom; absent when none (geekdojo/geekdojo-brain#1290). */
  roles?: string[];
  appAccess?: string;
  network?: string;
}

/** An operation by its permanent number and name. */
export interface OperationRef {
  no: number;
  name: string;
}

/** One account, as GET /api/accounts returns it (accounts.PersonRow). */
export interface PersonRow {
  id: string;
  username: string;
  displayName: string;
  email: string;
  emailConfirmed: boolean;
  enabled: boolean;
  /** The built-in role among the person's own roles that covers the rest, or "". */
  ownRole: string;
  /** Every own role, built-in and custom, sorted; [] for none (geekdojo/geekdojo-brain#1290). */
  ownRoles: string[];
  /** Every role they hold, own and through their groups (D30 union), [] for none. */
  effectiveRoles: string[];
  /** For each role any of their groups carries, those groups' names; absent when none. */
  roleFrom?: Record<string, string[]>;
  /** What every role they hold gives, the self operations included. */
  operations?: OperationRef[];
  /** "user", "admin" or "". */
  appAccess: string;
  groupIds: string[] | null;
  waiting: boolean;
  designated: DesignatedRole | null;
  locked: boolean;
  /** password, passkey, otp, recovery_codes. */
  signIn: string[] | null;
  codes: Codes | null;
  codesLow: boolean;
  /**
   * The newest stored sign-in, unix milliseconds. 0 means none is stored:
   * either the person never signed in, or their last sign-in is older than the
   * 30 days the identity service keeps sign-in events (F-1020-16).
   */
  lastSignIn: number;
}

/** One sign-in door in the status strip. */
export interface AccountsDoor {
  name: 'home' | 'app' | string;
  host: string;
  /** up, down or unknown. */
  state: string;
}

/** GET /api/accounts/status. */
export interface AccountsStatus {
  /** The identity service's state (ready, starting, …) or unknown. */
  identity: string;
  doors: AccountsDoor[];
  /** The installed apps that sign a person in only with a confirmed email (C12). */
  emailApps: string[];
}

/** A group, with the console roles it carries and the apps that receive it (client ids). */
export interface Group {
  id: string;
  name: string;
  roles?: string[];
  clients?: string[];
  /** What its roles give (geekdojo/geekdojo-brain#1288). */
  operations?: OperationRef[];
}

/** An app a group can be asked to list: groups-shaped takes group names, role-shaped a role. */
export interface GroupApp {
  clientId: string;
  name: string;
  shape: 'groups' | 'role' | string;
}

/** GET /api/accounts/groups: the groups and the apps a group can list. */
export interface GroupsRead {
  groups: Group[];
  apps: GroupApp[];
}

export async function listPeople(): Promise<PersonRow[]> {
  return (await jsonFetch<{ people: PersonRow[] | null }>('/api/accounts')).people ?? [];
}

export function getAccountsStatus(): Promise<AccountsStatus> {
  return jsonFetch<AccountsStatus>('/api/accounts/status');
}

export async function getWaitingCount(): Promise<number> {
  return (await jsonFetch<{ waiting: number }>('/api/accounts/waiting')).waiting;
}

export async function readGroups(): Promise<GroupsRead> {
  const r = await jsonFetch<{ groups: Group[] | null; apps: GroupApp[] | null }>('/api/accounts/groups');
  // A missing list reads as none: the api leaves roles and clients out when empty.
  const groups = (r.groups ?? []).map((g) => ({ ...g, roles: g.roles ?? [], clients: g.clients ?? [] }));
  return { groups, apps: r.apps ?? [] };
}

export function listGroups(): Promise<Group[]> {
  return readGroups().then((r) => r.groups);
}

/**
 * Opens /ws/accounts. onChange fires on each accounts.changed frame, onOpen on
 * every (re)connect, and onDrop when the socket closes unexpectedly, before
 * it reconnects. Returns a close function.
 */
export function openAccountsWS(onChange: () => void, onOpen: () => void, onDrop?: () => void): () => void {
  return openWS<{ type?: string }>(
    '/ws/accounts',
    (frame) => {
      if (frame?.type === 'accounts.changed') onChange();
    },
    onOpen,
    onDrop,
  );
}

/** One change of a batch: a kind that takes no value, and its spec. */
export interface Change {
  kind: string;
  spec: Record<string, unknown>;
}

/**
 * What a change request answered. setup is 409 setup_needed: turning on
 * "require a second step" needs a setup first, and methods are the ones
 * that meet it (geekdojo/geekdojo-brain#1167, #319).
 */
export type ChangeAnswer =
  | { type: 'jobs'; jobs: string[] }
  | { type: 'next'; next: string }
  | { type: 'confirm'; sentence: string; stateToken: string }
  | { type: 'setup'; sentence: string; methods: string[] };

/**
 * Sends one change to path with method and reads its answer. The Accounts
 * page and Profile (lib/profile.ts) share it.
 */
export async function postChange(
  path: string,
  body: Record<string, unknown>,
  method: 'POST' | 'PATCH' | 'PUT' | 'DELETE' = 'POST',
): Promise<ChangeAnswer> {
  const res = await apiFetch(path, {
    method,
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  });
  let b: Record<string, unknown> = {};
  try {
    const parsed = await res.json();
    if (parsed && typeof parsed === 'object') b = parsed as Record<string, unknown>;
  } catch {
    // no JSON body: the status decides below
  }
  const sentence = typeof b.error === 'string' && b.error ? b.error : undefined;
  if (res.status === 409 && b.code === 'confirm_needed' && typeof b.stateToken === 'string' && sentence) {
    return { type: 'confirm', sentence, stateToken: b.stateToken };
  }
  if (res.status === 409 && b.code === 'setup_needed' && Array.isArray(b.methods) && sentence) {
    return { type: 'setup', sentence, methods: b.methods.filter((m): m is string => typeof m === 'string') };
  }
  if (!res.ok) {
    throw new ApiError(`${path} → ${res.status}${sentence ? `: ${sentence}` : ''}`, res.status, sentence);
  }
  if (typeof b.next === 'string') return { type: 'next', next: b.next };
  if (typeof b.job === 'string') return { type: 'jobs', jobs: [b.job] };
  if (Array.isArray(b.jobs)) return { type: 'jobs', jobs: b.jobs.filter((j): j is string => typeof j === 'string') };
  throw new ApiError(`${path} → ${res.status}: no job in the answer`, res.status);
}

/** One account change, optionally with its value and a confirmed state token. */
export function requestChange(change: Change & { value?: string }, stateToken?: string): Promise<ChangeAnswer> {
  return postChange('/api/accounts/jobs', { ...change, ...(stateToken ? { stateToken } : {}) });
}

/** A batch of changes that take no value: one Job each, or one fresh sign-in for all. */
export function requestChanges(changes: Change[], stateToken?: string): Promise<ChangeAnswer> {
  return postChange('/api/accounts/jobs', { changes, ...(stateToken ? { stateToken } : {}) });
}

/** RESET PASSWORD: the temporary password travels only in the body. */
export function resetPassword(id: string, password: string, stateToken?: string): Promise<ChangeAnswer> {
  return postChange(`/api/accounts/${encodeURIComponent(id)}/reset-password`, {
    password,
    ...(stateToken ? { stateToken } : {}),
  });
}
