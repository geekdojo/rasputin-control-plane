'use client';

import { runsOnYaml } from '../../lib/runner-pool';
import type { GitHubAppStatus } from '../../lib/types';
import { CopyButton, DIM, FG, HAIR, Hint, SectionLabel } from '../kit';

// The runs-on lines to copy into a workflow (geekdojo/geekdojo-brain#1233),
// from Status, with how a workflow targets the pool beside them in the api's
// words (Bryce, 2027-01-01: name only, one architecture per pool).

const preStyle = {
  background: 'var(--rasp-field-bg)',
  border: `1px solid ${HAIR}`,
  color: FG,
  fontSize: 9,
  lineHeight: 1.5,
  padding: '8px 10px',
  margin: 0,
  whiteSpace: 'pre-wrap',
  wordBreak: 'break-all',
} as const;

export function RunsOnLines({ status, arch }: { status: GitHubAppStatus; arch: string }) {
  const privateLabel = status.runsOn?.private;
  const publicLabel = status.runsOn?.public;
  if (!privateLabel && !publicLabel) return null;
  const t = status.statements?.targeting;
  return (
    <div data-panel="runs-on" style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
      {privateLabel && (
        <div>
          <SectionLabel style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
            USE IT IN A WORKFLOW
            <span style={{ marginLeft: 'auto' }}>
              <CopyButton value={runsOnYaml(privateLabel, arch)} ariaLabel="Copy the runs-on example" />
            </span>
          </SectionLabel>
          <pre data-yaml="private" style={preStyle}>
            {runsOnYaml(privateLabel, arch)}
          </pre>
        </div>
      )}
      {publicLabel && (
        <div>
          <SectionLabel style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
            PUBLIC REPOSITORIES
            <span style={{ marginLeft: 'auto' }}>
              <CopyButton value={runsOnYaml(publicLabel, arch)} ariaLabel="Copy the public runs-on example" />
            </span>
          </SectionLabel>
          <pre data-yaml="public" style={preStyle}>
            {runsOnYaml(publicLabel, arch)}
          </pre>
        </div>
      )}
      {t && (
        <div data-targeting style={{ display: 'flex', flexDirection: 'column', gap: 3, color: DIM }}>
          <Hint>{t.exactName}</Hint>
          {publicLabel && <Hint>{t.publicName}</Hint>}
          <Hint>{t.oneArchitecture}</Hint>
        </div>
      )}
    </div>
  );
}
