'use client';

// Accounts → ACTIVITY (geekdojo/geekdojo-brain#323): everyone's sign-in
// activity, the session events only, under iam. The operator-action history
// is not shown here.

import { PageBody } from '../kit';
import { ActivityList, DEFAULT_ACTIVITY_DEPS, type ActivityDeps } from './ActivityList';

export const ACTIVITY_EMPTY = 'No sign-in activity yet.';

export function ActivityTab({ deps = DEFAULT_ACTIVITY_DEPS }: { deps?: ActivityDeps }) {
  return (
    <PageBody>
      <ActivityList own={false} person empty={ACTIVITY_EMPTY} deps={deps} />
    </PageBody>
  );
}
