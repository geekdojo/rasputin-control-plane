'use client';

// /account — "Your account" at the app door, https://signin.<cid>.internal
// (geekdojo/geekdojo-brain#319, ui.md §3.5). It sits outside the signed-in
// layout: the app door serves this page, its scripts and the self-only
// account routes, and nothing else. This page wires the screen to the api's
// /api/me client, /api/auth/me, the /ws/me stream and whole-page navigation,
// and reads ?signin=, where a sign-in sends the browser back, and the host.

import { useState } from 'react';
import { AccountScreen, type AccountDeps } from '../../components/profile/AccountScreen';
import { go } from '../../components/profile/PreUpdateSignIn';
import { signInReturn, type SignInReturn } from '../../components/SignInLauncher';
import { openMeWS } from '../../lib/api';
import { getMe } from '../../lib/auth';
import { profileClient } from '../../lib/profile';
import { networkClient } from '../../lib/radius';

const DEPS: AccountDeps = { client: profileClient, getMe, go, watch: openMeWS, network: { client: networkClient } };

export default function AccountPage() {
  // Read once on the client, as /login does; the screen shows them only
  // after its first read, so the prerendered page holds neither.
  const [returned] = useState<SignInReturn | null>(() =>
    typeof window === 'undefined' ? null : signInReturn(window.location.search),
  );
  const [host] = useState(() => (typeof window === 'undefined' ? '' : window.location.hostname));
  return <AccountScreen returned={returned} host={host} deps={DEPS} />;
}
