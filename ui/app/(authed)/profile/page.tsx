'use client';

// /profile — Profile, a top-nav page of its own (geekdojo/geekdojo-brain#319;
// Bryce, 2026-11-30: Settings is only for Rasputin). The signed-in layout
// renders it in both shells; it is the account shell's one page. This page
// wires the screen to the api's /api/me client, the /ws/me stream and whole-
// page navigation, and reads ?signin=, where a fresh sign-in sends the browser
// back.

import { useState } from 'react';
import { ProfileScreen, type ProfileDeps } from '../../../components/profile/ProfileScreen';
import { go } from '../../../components/profile/PreUpdateSignIn';
import { signInReturn, type SignInReturn } from '../../../components/SignInLauncher';
import { openMeWS } from '../../../lib/api';
import { useMe } from '../../../lib/me-context';
import { profileClient } from '../../../lib/profile';
import { networkClient } from '../../../lib/radius';

const DEPS: ProfileDeps = { client: profileClient, go, watch: openMeWS, network: { client: networkClient } };

export default function ProfilePage() {
  const me = useMe();
  // Read once on the client, as /login does.
  const [returned] = useState<SignInReturn | null>(() =>
    typeof window === 'undefined' ? null : signInReturn(window.location.search),
  );
  if (!me) return null;
  return <ProfileScreen me={me} returned={returned} deps={DEPS} />;
}
