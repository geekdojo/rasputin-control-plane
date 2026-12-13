'use client';

// Profile (geekdojo/geekdojo-brain#319, ui.md §3): a top-nav page where a
// signed-in person manages their own account. It reads GET /api/me and
// GET /api/me/credentials on mount, and again on each /ws/me frame and
// (re)connect: a change that runs at a fresh sign-in, or as a Job, reaches the
// open page through that frame, so nothing here follows a Job or polls. The
// newest read wins; an older one answering late is dropped.
//
// While me.preUpdate.needsPassword, the pre-update prompt stands in for
// SIGN-IN METHODS, and REQUIRE A SECOND STEP, SIGN OUT EVERYWHERE ELSE and
// EDIT NAME are hidden (ui.md §5.4): that account has no password yet.

import { useCallback, useEffect, useRef, useState } from 'react';
import { UserRound } from 'lucide-react';
import { Hint, PageBody, PageHeader, PageShell } from '../kit';
import { SIGN_IN_SENTENCES, type SignInReturn } from '../SignInLauncher';
import { errorSentence } from '../../lib/api';
import type { CurrentUser } from '../../lib/auth';
import type { ProfileAccount, ProfileClient, ProfileCredential } from '../../lib/profile';
import { AccessBanner } from './AccessBanner';
import { AccountSection } from './AccountSection';
import { AppearanceSection } from './AppearanceSection';
import { PROFILE_TITLE, PROFILE_UNREAD } from './copy';
import { PreUpdateSignIn } from './PreUpdateSignIn';
import { RequireSecondStep } from './RequireSecondStep';
import { SessionsSection } from './SessionsSection';
import { SignInMethods } from './SignInMethods';

export interface ProfileDeps {
  client: ProfileClient;
  /** Sends the whole page to a fresh sign-in. */
  go: (next: string) => void;
  /** Opens /ws/me: onChange on each frame and (re)connect; returns a close. */
  watch: (onChange: () => void) => () => void;
}

export function ProfileScreen({
  me,
  returned,
  deps,
}: {
  me: CurrentUser;
  /** Why the last fresh sign-in came back (?signin=), shown once. */
  returned: SignInReturn | null;
  deps: ProfileDeps;
}) {
  const { client, go, watch } = deps;
  const [account, setAccount] = useState<ProfileAccount | null>(null);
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

  const needsPassword = me.preUpdate?.needsPassword === true;

  return (
    <PageShell>
      <PageHeader icon={UserRound} title={PROFILE_TITLE} />
      <PageBody>
        {returned && (
          <p role="status" style={{ color: '#facc15', fontSize: 11, lineHeight: 1.6, margin: '0 0 16px' }}>
            {SIGN_IN_SENTENCES[returned]}
          </p>
        )}
        <AccessBanner me={me} />
        {error && (
          <Hint warn style={{ marginBottom: 16 }}>
            {error}
          </Hint>
        )}
        <AccountSection me={me} account={account} client={client} go={go} canEdit={!needsPassword} />
        {needsPassword ? (
          <PreUpdateSignIn />
        ) : (
          <>
            {credentials && account && (
              <SignInMethods credentials={credentials} clockSet={account.clockSet} client={client} go={go} />
            )}
            {account && <RequireSecondStep on={account.requireMFA} client={client} go={go} />}
          </>
        )}
        <SessionsSection browsers={account?.browsers ?? null} client={client} go={go} canEnd={!needsPassword} />
        <AppearanceSection />
      </PageBody>
    </PageShell>
  );
}
