'use client';

// Settings → NODE ACCESS (/settings/node-access).

import { PageBody } from '../../../../components/kit';
import { BMCSection } from '../../../../components/settings/BMCSection';
import { ConsoleRootPasswordSection } from '../../../../components/settings/ConsoleRootPasswordSection';
import { SSHKeySection } from '../../../../components/settings/SSHKeySection';

export default function SettingsNodeAccessPage() {
  return (
    <PageBody>
      <ConsoleRootPasswordSection />
      <div style={{ height: 32 }} />
      <SSHKeySection />
      <div style={{ height: 32 }} />
      <BMCSection />
    </PageBody>
  );
}
