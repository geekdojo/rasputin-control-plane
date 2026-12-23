'use client';

// Profile's two reads (geekdojo/geekdojo-brain#319, ui.md §3): GET /api/me
// and GET /api/me/credentials on mount, and again on each /ws/me frame and
// (re)connect. A change that runs at a fresh sign-in, or as a Job, reaches
// the open page through that frame, so nothing here follows a Job or polls.
// The newest read wins; an older one answering late is dropped. /profile and
// /account both read through it. tick goes up as each newest read ends, so
// a section with a read of its own (NETWORK, geekdojo/geekdojo-brain#1047)
// reads again after it, on the same /ws/me socket.

import { useCallback, useEffect, useRef, useState } from 'react';
import { errorSentence } from '../../lib/api';
import type { ProfileAccount, ProfileClient, ProfileCredential } from '../../lib/profile';
import { PROFILE_UNREAD } from './copy';
import type { Watch } from './parts';

export interface ProfileReads {
  account: ProfileAccount | null;
  credentials: ProfileCredential[] | null;
  /** The sentence for a read that failed; null once one succeeds. */
  error: string | null;
  /** 0 until the first read ends, then one more as each newest read ends. */
  tick: number;
}

export function useProfileReads(client: Pick<ProfileClient, 'getAccount' | 'listCredentials'>, watch: Watch): ProfileReads {
  const [account, setAccount] = useState<ProfileAccount | null>(null);
  const [credentials, setCredentials] = useState<ProfileCredential[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [tick, setTick] = useState(0);
  const latest = useRef(0);

  const read = useCallback(() => {
    const seq = ++latest.current;
    Promise.all([client.getAccount(), client.listCredentials()]).then(
      ([a, cs]) => {
        if (seq !== latest.current) return;
        setAccount(a);
        setCredentials(cs);
        setError(null);
        setTick((t) => t + 1);
      },
      (e) => {
        if (seq !== latest.current) return;
        setError(errorSentence(e, PROFILE_UNREAD));
        setTick((t) => t + 1);
      },
    );
  }, [client]);

  useEffect(() => {
    // Unmounting takes the next number, so no read still in flight stores.
    const seqs = latest;
    read();
    const close = watch(read);
    return () => {
      seqs.current++;
      close();
    };
  }, [read, watch]);

  return { account, credentials, error, tick };
}
