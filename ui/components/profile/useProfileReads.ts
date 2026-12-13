'use client';

// Profile's two reads (geekdojo/geekdojo-brain#319, ui.md §3): GET /api/me
// and GET /api/me/credentials on mount, and again on each /ws/me frame and
// (re)connect. A change that runs at a fresh sign-in, or as a Job, reaches
// the open page through that frame, so nothing here follows a Job or polls.
// The newest read wins; an older one answering late is dropped. /profile and
// /account both read through it.

import { useCallback, useEffect, useRef, useState } from 'react';
import { errorSentence } from '../../lib/api';
import type { ProfileClient, ProfileCredential } from '../../lib/profile';
import { PROFILE_UNREAD } from './copy';
import type { ProfileAccountView, Watch } from './parts';

export interface ProfileReads {
  account: ProfileAccountView | null;
  credentials: ProfileCredential[] | null;
  /** The sentence for a read that failed; null once one succeeds. */
  error: string | null;
}

export function useProfileReads(client: Pick<ProfileClient, 'getAccount' | 'listCredentials'>, watch: Watch): ProfileReads {
  const [account, setAccount] = useState<ProfileAccountView | null>(null);
  const [credentials, setCredentials] = useState<ProfileCredential[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const latest = useRef(0);

  const read = useCallback(() => {
    const seq = ++latest.current;
    Promise.all([client.getAccount(), client.listCredentials()]).then(
      ([a, cs]) => {
        if (seq !== latest.current) return;
        setAccount(a);
        setCredentials(cs);
        setError(null);
      },
      (e) => {
        if (seq === latest.current) setError(errorSentence(e, PROFILE_UNREAD));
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

  return { account, credentials, error };
}
