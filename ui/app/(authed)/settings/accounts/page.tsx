'use client';

// /settings/accounts — the ACCOUNTS tab's PEOPLE screen
// (geekdojo/geekdojo-brain#1020). The screen reads useSearchParams for the
// drawer's ?id=, which must sit under a Suspense boundary for the static
// export.

import { Suspense } from 'react';
import { AccountsScreen } from '../../../../components/accounts/AccountsScreen';

export default function SettingsAccountsPage() {
  return (
    <Suspense fallback={null}>
      <AccountsScreen />
    </Suspense>
  );
}
