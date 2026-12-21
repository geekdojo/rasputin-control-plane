// The Accounts screen's test harness (geekdojo/geekdojo-brain#1020): the
// fixture people, a stubbed api over a mutable state, sockets the test
// drives, and the router contexts with a recording router. Import test/dom
// before this module.
import { json, render, settle, stubFetch, type Call, type Route } from './dom';
import assert from 'node:assert/strict';
import { act, type ReactNode } from 'react';
// Non-public Next paths, as in test/authed-layout.test.tsx (F-1005-32).
import { AppRouterContext, type AppRouterInstance } from 'next/dist/shared/lib/app-router-context.shared-runtime';
import { PathnameContext, SearchParamsContext } from 'next/dist/shared/lib/hooks-client-context.shared-runtime';
import type { AccountsStatus, GroupsRead, PersonRow } from '../lib/accounts';

/** A person; effectiveRoles defaults to their own role alone (no group gives one). */
export function person(over: Partial<PersonRow> & { id: string; username: string }): PersonRow {
  return {
    effectiveRoles: over.ownRole ? [over.ownRole] : [],
    displayName: '',
    email: '',
    emailConfirmed: true,
    enabled: true,
    ownRole: '',
    appAccess: 'user',
    groupIds: [],
    waiting: false,
    designated: null,
    locked: false,
    signIn: ['password'],
    codes: null,
    codesLow: false,
    lastSignIn: Date.now() - 2 * 60_000,
    ...over,
  };
}

// Opaque ids that share nothing with any name or email.
export const ME = person({
  id: '7f3e0001',
  username: 'zelda',
  displayName: 'Zelda Quinn',
  email: 'zelda@example.com',
  ownRole: 'admin',
  appAccess: 'admin',
  signIn: ['password', 'passkey'],
});
export const KIM = person({ id: '7f3e0002', username: 'kimber', displayName: 'Kimber Lane', email: 'kimber@example.com', signIn: ['password', 'otp'] });
export const LOCKED = person({ id: '7f3e0003', username: 'lockwood', displayName: 'Lockwood Ray', email: 'lockwood@example.com', locked: true });
export const OFF = person({ id: '7f3e0004', username: 'offred', displayName: 'Offred Gray', email: 'offred@example.com', enabled: false });
export const DES = person({
  id: '7f3e0005',
  username: 'desmond',
  displayName: 'Desmond Hume',
  email: 'desmond@example.com',
  designated: { role: 'admin' },
});
export const LOW = person({
  id: '7f3e0006',
  username: 'lowell',
  displayName: 'Lowell Park',
  email: 'lowell@example.com',
  ownRole: 'operator',
  signIn: ['password', 'passkey', 'recovery_codes'],
  codes: { remaining: 2, total: 10 },
  codesLow: true,
  lastSignIn: 0,
});
export const MAYA = person({
  id: '7f3e0007',
  username: 'maya',
  displayName: 'Maya',
  email: 'maya@example.com',
  emailConfirmed: false,
  appAccess: '',
  waiting: true,
});
export const NEWBIE = person({
  id: '7f3e0008',
  username: 'newbie',
  displayName: 'Newbie Stone',
  email: 'newbie@example.com',
  emailConfirmed: false,
  appAccess: '',
  waiting: true,
  designated: { role: 'operator' },
});

export const STATUS: AccountsStatus = {
  identity: 'ready',
  doors: [
    { name: 'home', host: 'https://bench.local', state: 'up' },
    { name: 'app', host: 'https://signin.bench.internal', state: 'down' },
  ],
  emailApps: ['Immich', 'Vaultwarden', 'Mealie'],
};

export interface ApiState {
  people: PersonRow[];
  status: AccountsStatus;
  waiting: number;
  /** Answers POST /api/accounts/jobs and the reset route; undefined → 202 {jobs:['j1']}. */
  post?: (call: Call, body: Record<string, unknown>) => Response | undefined;
  /** GET /api/accounts/groups' answer; undefined → one group, family, and no apps. */
  groups?: GroupsRead;
  /** Answers each GET of the reads instead of the state, when set. */
  refuse?: (call: Call) => Response | undefined;
}

export function apiState(over: Partial<ApiState> = {}): ApiState {
  return {
    people: [ME, KIM, LOCKED, OFF, DES, LOW, MAYA, NEWBIE],
    status: STATUS,
    waiting: 2,
    ...over,
  };
}

export function accountsRoute(s: ApiState): Route {
  return (c) => {
    const u = c.url;
    if (c.method === 'GET') {
      if (u.endsWith('/api/auth/me')) return json(200, { sub: ME.id, name: ME.username, roles: ['admin'] });
      const refused = /\/api\/accounts(\/status|\/waiting|\/groups)?$/.test(u) ? s.refuse?.(c) : undefined;
      if (refused) return refused;
      if (u.endsWith('/api/accounts')) return json(200, { people: s.people });
      if (u.endsWith('/api/accounts/status')) return json(200, s.status);
      if (u.endsWith('/api/accounts/waiting')) return json(200, { waiting: s.waiting });
      if (u.endsWith('/api/accounts/groups')) return json(200, s.groups ?? { groups: [{ id: 'g-1', name: 'family' }], apps: [] });
      return undefined;
    }
    if (c.method === 'POST' && (u.endsWith('/api/accounts/jobs') || u.endsWith('/reset-password'))) {
      const body = JSON.parse(c.body ?? '{}') as Record<string, unknown>;
      return s.post?.(c, body) ?? json(202, body.changes ? { jobs: ['j1'] } : { job: 'j1' });
    }
    return undefined;
  };
}

// A WebSocket the test drives: it opens and delivers frames when told to.
export class DrivenSocket {
  static all: DrivenSocket[] = [];
  onopen: (() => void) | null = null;
  onmessage: ((m: { data: string }) => void) | null = null;
  onclose: (() => void) | null = null;
  onerror: (() => void) | null = null;
  closed = false;
  constructor(readonly url: string) {
    DrivenSocket.all.push(this);
  }
  close(): void {
    this.closed = true;
  }
}

export function socket(path: string): DrivenSocket {
  const s = DrivenSocket.all.filter((w) => w.url.endsWith(path) && !w.closed);
  assert.equal(s.length, 1, `one open ${path} socket`);
  return s[0];
}

export async function frames(s: DrivenSocket, ...fs: object[]): Promise<void> {
  await act(async () => {
    for (const f of fs) s.onmessage?.({ data: JSON.stringify(f) });
  });
  await settle();
}

export async function reopen(s: DrivenSocket): Promise<void> {
  await act(async () => s.onopen?.());
  await settle();
}

export interface Mounted {
  container: HTMLElement;
  calls: Call[];
  navigated: string[];
  text: () => string;
  unmount: () => Promise<void>;
}

/** Renders ui under the router contexts at location, over route, with driven sockets. */
export async function mountWith(location: string, route: Route, ui: ReactNode): Promise<Mounted> {
  const [pathname, query = ''] = location.split('?');
  window.history.replaceState(null, '', location);
  const g = globalThis as unknown as { WebSocket: unknown };
  const realWS = g.WebSocket;
  DrivenSocket.all = [];
  g.WebSocket = DrivenSocket;
  const stub = stubFetch(route);
  const navigated: string[] = [];
  const noop = () => {};
  const router = {
    back: noop,
    forward: noop,
    refresh: noop,
    prefetch: noop,
    push: (to: string) => navigated.push(to),
    replace: (to: string) => navigated.push(to),
  } as unknown as AppRouterInstance;
  const r = await render(
    <AppRouterContext.Provider value={router}>
      <PathnameContext.Provider value={pathname}>
        <SearchParamsContext.Provider value={new URLSearchParams(query)}>{ui}</SearchParamsContext.Provider>
      </PathnameContext.Provider>
    </AppRouterContext.Provider>,
  );
  return {
    container: r.container,
    calls: stub.calls,
    navigated,
    text: () => document.body.textContent ?? '',
    unmount: async () => {
      await r.unmount();
      stub.restore();
      g.WebSocket = realWS;
      window.history.replaceState(null, '', '/');
    },
  };
}
