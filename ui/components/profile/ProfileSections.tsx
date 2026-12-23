'use client';

// The sections Profile and "Your account" both show (geekdojo/geekdojo-brain#319,
// ui.md §3.1, §3.5): the role-less banner, YOUR ACCOUNT, the codes-running-low
// banner (geekdojo/geekdojo-brain#330), SIGN-IN METHODS,
// REQUIRE A SECOND STEP, NETWORK when given its client
// (geekdojo/geekdojo-brain#1047) and SESSIONS.
//
// While me.preUpdate.needsPassword, the pre-update prompt stands in for
// SIGN-IN METHODS, and REQUIRE A SECOND STEP, SIGN OUT EVERYWHERE ELSE and
// EDIT NAME are hidden (ui.md §5.4): that account has no password yet.

import { Hint } from '../kit';
import type { CurrentUser } from '../../lib/auth';
import type { ProfileClient } from '../../lib/profile';
import type { NetworkClient, SaveFile } from '../../lib/radius';
import { NetworkSection } from './NetworkSection';
import { AccessBanner } from './AccessBanner';
import { codesLowBanner } from './copy';
import { AccountSection } from './AccountSection';
import { AppsSection } from './AppsSection';
import { DevicesSection } from './DevicesSection';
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
  network,
}: {
  me: CurrentUser;
  reads: ProfileReads;
  client: ProfileClient;
  go: (next: string) => void;
  /** Where ADD A PASSKEY FOR APPS links to: "Your account" at the app door; null hides it. */
  appDoor: string | null;
  /** NETWORK's client, and its file save for tests; absent shows no NETWORK. */
  network?: { client: NetworkClient; saveFile?: SaveFile };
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
      {network && !needsPassword && <NetworkSection client={network.client} saveFile={network.saveFile} go={go} tick={reads.tick} />}
      <AppsSection />
      {account && <DevicesSection me={me} account={account} go={go} />}
      <SessionsSection browsers={account?.browsers ?? null} client={client} go={go} canEnd={!needsPassword} />
    </>
  );
}
