'use client';

// /settings — three routed tabs (geekdojo/geekdojo-brain#1019):
//   • PROFILE (/settings): APPEARANCE, and the pre-update prompt for a session
//     from before the sign-in update (geekdojo/geekdojo-brain#1005; lib/bridge
//     names /settings as its home).
//   • CLUSTER (/settings/cluster): NAME, DEPLOYMENT MODE, NETWORK DNS and
//     METRICS & LOGS.
//   • NODE ACCESS (/settings/node-access): CONSOLE ROOT PASSWORD, SSH KEY FOR
//     NEW NODES and BMC.
// The tabs and every section's anchor live in components/settings/routes.ts.
// This layout holds no state and makes no request.

import { Settings as SettingsIcon } from 'lucide-react';
import { PageHeader, PageShell, PageTabs } from '../../../components/kit';
import { SETTINGS_TABS } from '../../../components/settings/routes';

export default function SettingsLayout({ children }: { children: React.ReactNode }) {
  return (
    <PageShell>
      <PageHeader icon={SettingsIcon} title="SETTINGS" />
      <PageTabs label="Settings" tabs={SETTINGS_TABS} />
      {children}
    </PageShell>
  );
}
