'use client';

// The ACCOUNTS tab's sub-tabs (geekdojo/geekdojo-brain#1021, ui.md §2.1):
// PEOPLE, ROLES, GROUPS, CLAIMS, SIGN-IN POLICY, ACTIVITY and APPS, the smaller strip for
// tabs nested inside a tab, and RADIUS while RADIUS is enabled
// (geekdojo/geekdojo-brain#1047). The routes live in
// components/accounts/routes.ts. The layout holds the one shared RADIUS
// state (RadiusProvider), which outlives the sub-tabs, so the tab bar and
// every sub-tab read the same state.

import { PageTabs } from '../../../../components/kit';
import { RadiusProvider } from '../../../../components/accounts/radiusState';
import { useAccountsTabs } from '../../../../components/accounts/routes';

function AccountsTabs() {
  return <PageTabs label="Accounts" tabs={useAccountsTabs()} variant="secondary" />;
}

export default function AccountsLayout({ children }: { children: React.ReactNode }) {
  return (
    <RadiusProvider>
      <AccountsTabs />
      {children}
    </RadiusProvider>
  );
}
