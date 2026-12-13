'use client';

// The sections Profile and "Your account" both show (geekdojo/geekdojo-brain#319,
// ui.md §3.1, §3.5): the role-less banner, YOUR ACCOUNT, the codes-running-low
// banner (geekdojo/geekdojo-brain#330), SIGN-IN METHODS,
// REQUIRE A SECOND STEP and SESSIONS.
//
// While me.preUpdate.needsPassword, the pre-update prompt stands in for
// SIGN-IN METHODS, and REQUIRE A SECOND STEP, SIGN OUT EVERYWHERE ELSE and
// EDIT NAME are hidden (ui.md §5.4): that account has no password yet.

import { Hint } from '../kit';
import type { CurrentUser } from '../../lib/auth';
import type { ProfileClient } from '../../lib/profile';
import { AccessBanner } from './AccessBanner';
import { codesLowBanner } from './copy';
import { AccountSection } from './AccountSection';
import { PreUpdateSignIn } from './PreUpdateSignIn';
import { RequireSecondStep } from './RequireSecondStep';
import { SessionsSection } from './SessionsSection';
import { SignInMethods } from './SignInMethods';
import type { ProfileReads } from './useProfileReads';

export function ProfileSections({
  me,
  reads,
  client,
  go,
  appDoor,
}: {
  me: CurrentUser;
  reads: ProfileReads;
  client: ProfileClient;
  go: (next: string) => void;
  /** Where ADD A PASSKEY FOR APPS links to: "Your account" at the app door; null hides it. */
  appDoor: string | null;
}) {
  const { account, credentials, error } = reads;
  const needsPassword = me.preUpdate?.needsPassword === true;
  const lowCodes = credentials?.find((c) => c.kind === 'recovery_codes' && c.low);
  return (
    <>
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
          {lowCodes && (
            <Hint warn style={{ marginBottom: 16 }}>
              {codesLowBanner(lowCodes.remaining ?? 0)}
            </Hint>
          )}
          {credentials && account && (
            <SignInMethods credentials={credentials} clockSet={account.clockSet} appDoor={appDoor} client={client} go={go} />
          )}
          {account && <RequireSecondStep on={account.requireMFA} client={client} go={go} />}
        </>
      )}
      <SessionsSection browsers={account?.browsers ?? null} client={client} go={go} canEnd={!needsPassword} />
    </>
  );
}
