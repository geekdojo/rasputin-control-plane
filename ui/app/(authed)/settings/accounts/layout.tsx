'use client';

// The ACCOUNTS tab's sub-tabs (geekdojo/geekdojo-brain#1021, ui.md §2.1):
// PEOPLE, ROLES, GROUPS, CLAIMS, SIGN-IN POLICY and ACTIVITY, the smaller strip for
// tabs nested inside a tab. The routes live in components/accounts/routes.ts.
// This layout holds no state and makes no request.

import { PageTabs } from '../../../../components/kit';
import { ACCOUNTS_TABS } from '../../../../components/accounts/routes';

export default function AccountsLayout({ children }: { children: React.ReactNode }) {
  return (
    <>
      <PageTabs label="Accounts" tabs={ACCOUNTS_TABS} variant="secondary" />
      {children}
    </>
  );
}
