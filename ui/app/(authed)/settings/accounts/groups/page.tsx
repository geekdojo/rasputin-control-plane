'use client';

// /settings/accounts/groups — GROUPS (geekdojo/geekdojo-brain#1021). The
// drawer follows ?id=, read through useSearchParams, which must sit under a
// Suspense boundary for the static export.

import { Suspense } from 'react';
import { GroupsTab } from '../../../../../components/accounts/GroupsTab';

export default function AccountsGroupsPage() {
  return (
    <Suspense fallback={null}>
      <GroupsTab />
    </Suspense>
  );
}
