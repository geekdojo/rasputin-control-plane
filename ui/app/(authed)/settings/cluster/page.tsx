'use client';

// Settings → CLUSTER (/settings/cluster).

import { PageBody } from '../../../../components/kit';
import { ClusterNameSection } from '../../../../components/settings/ClusterNameSection';
import { DeploymentModeSection } from '../../../../components/settings/DeploymentModeSection';
import { MetricsAndLogsSection } from '../../../../components/settings/MetricsAndLogsSection';
import { NetworkDNSSection } from '../../../../components/settings/NetworkDNSSection';

export default function SettingsClusterPage() {
  return (
    <PageBody>
      <ClusterNameSection />
      <div style={{ height: 32 }} />
      <DeploymentModeSection />
      <div style={{ height: 32 }} />
      <NetworkDNSSection />
      <div style={{ height: 32 }} />
      <MetricsAndLogsSection />
    </PageBody>
  );
}
