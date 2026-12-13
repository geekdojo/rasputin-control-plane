'use client';

// One account change's answers (ui.md §2.2): a 202 follows its Jobs and
// shows "Follow it in Tasks →"; a {next} answer sends the browser to the
// fresh sign-in, at whose callback the change runs; a 409 confirm_needed
// opens ConfirmModal with the api's consequence sentence, and CONFIRM resends
// the change with the state token; a 409 setup_needed carries its sentence
// and the methods that meet it. A refusal shows the api's sentence as given.

import { useCallback, useState } from 'react';
import { errorSentence } from '../../lib/api';
import type { ChangeAnswer } from '../../lib/accounts';

/** Shown when a change fails without an api sentence. */
export const CHANGE_FAILED = "Rasputin couldn't send the change. Check the connection and try again.";

/** Sends a change, with the state token once the person confirmed. */
export type Send = (stateToken?: string) => Promise<ChangeAnswer>;

export interface ChangeDeps {
  /** Follows the Jobs a 202 named. */
  follow: (jobIds: string[]) => void;
  /** Sends the whole page to a fresh sign-in. */
  go: (next: string) => void;
}

export interface AccountChange {
  run: (send: Send) => Promise<void>;
  busy: boolean;
  error: string | null;
  /** The Jobs the last change started. */
  jobs: string[] | null;
  /** The consequence sentence waiting for CONFIRM, if any. */
  confirm: { sentence: string; resend: () => void } | null;
  /** The setup the last change needs first: its sentence and methods. */
  setup: { sentence: string; methods: string[] } | null;
  cancel: () => void;
}

export function useAccountChange({ follow, go }: ChangeDeps): AccountChange {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [jobs, setJobs] = useState<string[] | null>(null);
  const [confirm, setConfirm] = useState<AccountChange['confirm']>(null);
  const [setup, setSetup] = useState<AccountChange['setup']>(null);

  async function send(change: Send, stateToken?: string): Promise<void> {
    setBusy(true);
    setError(null);
    setJobs(null);
    setSetup(null);
    try {
      const ans = await change(stateToken);
      if (ans.type === 'jobs') {
        follow(ans.jobs);
        setJobs(ans.jobs);
      } else if (ans.type === 'next') {
        go(ans.next);
      } else if (ans.type === 'setup') {
        setSetup({ sentence: ans.sentence, methods: ans.methods });
      } else {
        setConfirm({ sentence: ans.sentence, resend: () => void send(change, ans.stateToken) });
      }
    } catch (e) {
      setError(errorSentence(e, CHANGE_FAILED));
    } finally {
      setBusy(false);
    }
  }

  const cancel = useCallback(() => setConfirm(null), []);

  return { run: (change) => send(change), busy, error, jobs, confirm, setup, cancel };
}
