// The Accounts definitions' client (geekdojo/geekdojo-brain#1021, ui.md
// §2.3-2.4): GET /api/accounts/policy (SIGN-IN POLICY, the rules the api
// enforces) and /api/accounts/claims (CLAIMS and each person's values). The
// roles' reads are lib/roles.ts (geekdojo/geekdojo-brain#1290). Changes go
// through lib/accounts.ts, as every account change does.

import { useEffect, useState } from 'react';
import { errorSentence, jsonFetch } from './api';

/** GET /api/accounts/policy. */
export interface SignInPolicy {
  secondStep: { requiredForAll: boolean; personCanRequire: boolean };
  password: { min: number; max: number; notUsername: boolean; notEmail: boolean; denyList: boolean };
  failedSignIns: { freeFailures: number; minWaitSeconds: number; maxWaitSeconds: number; accountHoldAfter: number };
  newAccounts: { homeNetworkOnly: boolean; maxWaiting: number };
  sessionSeconds: number;
}

/** A custom claim: its kind, allowed values (none for any) and the apps that receive it. */
export interface ClaimRow {
  name: string;
  /** text, list, boolean or number. */
  kind: string;
  values: string[];
  /** The client ids of the apps that receive it. */
  clients: string[];
}

/** An app a claim can be sent to. */
export interface ClaimApp {
  clientId: string;
  name: string;
}

/** A claim name nobody defines: built in (no app), or one an app reads for its own access. */
export interface FixedClaim {
  name: string;
  app?: string;
}

/** GET /api/accounts/claims. */
export interface Claims {
  claims: ClaimRow[];
  apps: ClaimApp[];
  fixed: FixedClaim[];
  /** Account id, then claim name, then values. */
  held: Record<string, Record<string, string[]>>;
}

export function getPolicy(): Promise<SignInPolicy> {
  return jsonFetch<SignInPolicy>('/api/accounts/policy');
}

export function getClaims(): Promise<Claims> {
  return jsonFetch<Claims>('/api/accounts/claims');
}

/**
 * Reads read() on mount and again whenever key changes (a fact: the people
 * the page read again), never on a timer. A refused read shows no data: the
 * api's sentence, or fallback.
 */
export function useRead<T>(read: () => Promise<T>, key: unknown, fallback: string): { data: T | null; error: string | null } {
  const [state, setState] = useState<{ data: T | null; error: string | null }>({ data: null, error: null });
  useEffect(() => {
    let live = true;
    read().then(
      (data) => live && setState({ data, error: null }),
      (e: unknown) => live && setState({ data: null, error: errorSentence(e, fallback) }),
    );
    return () => {
      live = false;
    };
  }, [read, key, fallback]);
  return state;
}
