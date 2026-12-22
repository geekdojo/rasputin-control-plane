'use client';

// ACTIVITY on Profile (geekdojo/geekdojo-brain#323): the signed-in person's
// own sign-in activity, through the self route. Profile only: "Your account"
// at the app door does not show it.

import { SectionLabel } from '../kit';
import { ActivityList, DEFAULT_ACTIVITY_DEPS, type ActivityDeps } from '../accounts/ActivityList';

export const PROFILE_ACTIVITY_EMPTY = 'No sign-in activity on your account yet.';

export function ActivitySection({ deps = DEFAULT_ACTIVITY_DEPS }: { deps?: ActivityDeps }) {
  return (
    <section style={{ marginBottom: 24 }}>
      <SectionLabel id="activity">ACTIVITY</SectionLabel>
      <ActivityList own person={false} empty={PROFILE_ACTIVITY_EMPTY} deps={deps} />
    </section>
  );
}
