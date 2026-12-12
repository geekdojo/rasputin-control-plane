'use client';

// Reads the Accounts page and keeps it current from facts, never a timer
// (geekdojo/geekdojo-brain#1020, F-1020-03, F-1020-15). The people, the
// strip's status and the waiting count are read again, together, when:
//   • a /ws/accounts frame arrives (the notifier: sign-ups, sign-ins,
//     lockouts and every admin change to a person, the unlock included);
//   • that socket (re)connects, so a change missed while it was down shows;
//   • an account Job the page follows ends on /ws/jobs (its id came from a
//     202 answer).
// One read runs at a time and at most one more is queued, so a burst of
// events costs at most two reads of each route.

import { useCallback, useEffect, useRef, useState } from 'react';
import { errorSentence, openJobsWS } from '../../lib/api';
import {
  getAccountsStatus,
  getWaitingCount,
  listPeople,
  openAccountsWS,
  type AccountsStatus,
  type PersonRow,
} from '../../lib/accounts';
import type { JobEvent } from '../../lib/types';

/** Shown when a read fails without an api sentence (the network, say). */
export const READ_FAILED = "Rasputin couldn't read the accounts. Check the connection and try again.";

export interface AccountsDeps {
  listPeople: () => Promise<PersonRow[]>;
  getAccountsStatus: () => Promise<AccountsStatus>;
  getWaitingCount: () => Promise<number>;
  openAccountsWS: (onChange: () => void, onOpen: () => void) => () => void;
  openJobsWS: (onEvent: (ev: JobEvent) => void, onOpen?: () => void) => () => void;
}

const DEFAULT_DEPS: AccountsDeps = { listPeople, getAccountsStatus, getWaitingCount, openAccountsWS, openJobsWS };

/**
 * Wraps read so one call runs at a time: a call while one runs queues one
 * more, and further calls while that is queued add nothing.
 */
export function coalesce(read: () => Promise<void>): () => void {
  let running = false;
  let queued = false;
  const run = () => {
    if (running) {
      queued = true;
      return;
    }
    running = true;
    read().finally(() => {
      running = false;
      if (queued) {
        queued = false;
        run();
      }
    });
  };
  return run;
}

export interface Accounts {
  people: PersonRow[] | null;
  status: AccountsStatus | null;
  waiting: number | null;
  /** The first failed read's sentence, as the api gave it. */
  error: string | null;
  /** Follows these account Jobs: the page reads again when each ends. */
  follow: (jobIds: string[]) => void;
}

export function useAccounts(deps: AccountsDeps = DEFAULT_DEPS): Accounts {
  const [people, setPeople] = useState<PersonRow[] | null>(null);
  const [status, setStatus] = useState<AccountsStatus | null>(null);
  const [waiting, setWaiting] = useState<number | null>(null);
  const [error, setError] = useState<string | null>(null);
  const followed = useRef(new Set<string>());

  useEffect(() => {
    let live = true;
    const read = async () => {
      const [p, s, w] = await Promise.allSettled([deps.listPeople(), deps.getAccountsStatus(), deps.getWaitingCount()]);
      if (!live) return;
      // A refused read shows no rows: never a stale list beside the refusal.
      setPeople(p.status === 'fulfilled' ? p.value : null);
      setStatus(s.status === 'fulfilled' ? s.value : null);
      setWaiting(w.status === 'fulfilled' ? w.value : null);
      const failed = [p, s, w].find((r): r is PromiseRejectedResult => r.status === 'rejected');
      setError(failed ? errorSentence(failed.reason, READ_FAILED) : null);
    };
    const run = coalesce(read);
    run();
    const closeAccounts = deps.openAccountsWS(run, run);
    const closeJobs = deps.openJobsWS((ev) => {
      if ((ev.type === 'succeeded' || ev.type === 'failed') && followed.current.delete(ev.jobId)) run();
    });
    return () => {
      live = false;
      closeAccounts();
      closeJobs();
    };
  }, [deps]);

  const follow = useCallback((jobIds: string[]) => {
    for (const id of jobIds) followed.current.add(id);
  }, []);

  return { people, status, waiting, error, follow };
}
