'use client';

// /settings — three routed tabs (geekdojo/geekdojo-brain#1019):
//   • PROFILE (/settings): APPEARANCE, and the pre-update prompt for a session
//     from before the sign-in update (geekdojo/geekdojo-brain#1005; lib/bridge
//     names /settings as its home).
//   • CLUSTER (/settings/cluster): NAME, DEPLOYMENT MODE, NETWORK DNS and
//     METRICS & LOGS.
//   • NODE ACCESS (/settings/node-access): CONSOLE ROOT PASSWORD, SSH KEY FOR
//     NEW NODES and BMC.
//   • ACCOUNTS (/settings/accounts): the people and those waiting for access
//     (geekdojo/geekdojo-brain#1020).
// The tabs and every section's anchor live in components/settings/routes.ts.
// This layout holds no state and makes no request.
//
// It shows only the tabs the signed-in person may open, from the
// capabilities in MeContext (lib/access.ts; geekdojo/geekdojo-brain#1022,
// ui.md §1.3). ACCOUNTS carries the waiting count the console shell reads;
// outside it WaitingContext is null and the tab shows no count.

import { Settings as SettingsIcon } from 'lucide-react';
import { PageHeader, PageShell, PageTabs } from '../../../components/kit';
import { SETTINGS_TABS, settingsHref } from '../../../components/settings/routes';
import { useWaiting } from '../../../components/shell/waiting';
import { settingsTabsFor } from '../../../lib/access';
import { useMe } from '../../../lib/me-context';

const ACCOUNTS_HREF = settingsHref('accounts');

export default function SettingsLayout({ children }: { children: React.ReactNode }) {
  const waiting = useWaiting();
  const tabs = settingsTabsFor(useMe(), SETTINGS_TABS).map((t) =>
    t.href === ACCOUNTS_HREF ? { ...t, badge: waiting ?? undefined } : t,
  );
  return (
    <PageShell>
      <PageHeader icon={SettingsIcon} title="SETTINGS" />
      <PageTabs label="Settings" tabs={tabs} />
      {children}
    </PageShell>
  );
}
