'use client';

// Profile (geekdojo/geekdojo-brain#319, ui.md §3): a top-nav page where a
// signed-in person manages their own account: Profile's sections
// (ProfileSections) over its reads (useProfileReads), and APPEARANCE. The
// me it shows is the signed-in layout's, which re-reads it on /ws/me.

import { UserRound } from 'lucide-react';
import { PageBody, PageHeader, PageShell } from '../kit';
import { SIGN_IN_SENTENCES, type SignInReturn } from '../SignInLauncher';
import type { CurrentUser } from '../../lib/auth';
import type { ProfileClient } from '../../lib/profile';
import type { NetworkClient, SaveFile } from '../../lib/radius';
import { ActivitySection } from './ActivitySection';
import { AppearanceSection } from './AppearanceSection';
import { PROFILE_TITLE } from './copy';
import type { Watch } from './parts';
import { ProfileSections } from './ProfileSections';
import { useProfileReads } from './useProfileReads';

export interface ProfileDeps {
  client: ProfileClient;
  /** Sends the whole page to a fresh sign-in. */
  go: (next: string) => void;
  /** Opens /ws/me: onChange on each frame and (re)connect; returns a close. */
  watch: Watch;
  /** NETWORK's client (geekdojo/geekdojo-brain#1047); absent shows no NETWORK. */
  network?: { client: NetworkClient; saveFile?: SaveFile };
}

/** A fresh sign-in's return sentence (?signin=), shown once. */
export function ReturnLine({ returned }: { returned: SignInReturn | null }) {
  if (!returned) return null;
  return (
    <p role="status" style={{ color: '#facc15', fontSize: 11, lineHeight: 1.6, margin: '0 0 16px' }}>
      {SIGN_IN_SENTENCES[returned]}
    </p>
  );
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
  const reads = useProfileReads(client, watch);
  return (
    <PageShell>
      <PageHeader icon={UserRound} title={PROFILE_TITLE} />
      <PageBody>
        <ReturnLine returned={returned} />
        <ProfileSections me={me} reads={reads} client={client} go={go} appDoor={reads.account?.appDoor ?? null} network={deps.network} />
        <ActivitySection />
        <AppearanceSection />
      </PageBody>
    </PageShell>
  );
}
