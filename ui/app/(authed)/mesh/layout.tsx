'use client';

import { GitBranch } from 'lucide-react';
import { useCallback, useEffect, useMemo, useState } from 'react';
import { applyMesh, getMeshState, openMeshWS, reconcileMesh } from '../../../lib/api';
import { MeshStateContext } from '../../../lib/mesh-state-context';
import type { MeshStateEnvelope } from '../../../lib/types';
import {
  Badge,
  Btn,
  DIM,
  HAIR,
  Hint,
  PageHeader,
  PageShell,
  PageTabs,
  StatusStrip,
  Tok,
  type PageTab,
} from '../../../components/kit';
import { ACCENT, MONO } from '../../../components/ui-theme';

const TABS: PageTab[] = [
  { label: 'OVERVIEW', href: '/mesh' },
  { label: 'DEVICES', href: '/mesh/devices' },
  { label: 'KEYS', href: '/mesh/keys' },
  { label: 'ROUTES', href: '/mesh/routes' },
  { label: 'ADVANCED', href: '/mesh/advanced' },
];

/**
 * The strip's word for the api's mesh backend value (api/internal/mesh: each
 * Client's Backend()). The real coordinator's value is the engine's name,
 * which a page never shows (Feature #951, F-1020-32), so every value maps to
 * fixed copy and an unrecognised one reads unknown.
 */
const BACKEND_WORD: Record<string, string> = {
  headscale: 'real',
  mock: 'mock',
  unavailable: 'unavailable',
};

function backendWord(backend: string): string {
  return Object.hasOwn(BACKEND_WORD, backend) ? BACKEND_WORD[backend] : 'unknown';
}

export default function MeshLayout({ children }: { children: React.ReactNode }) {
  const [env, setEnv] = useState<MeshStateEnvelope | null>(null);
  const [busy, setBusy] = useState<'apply' | 'reconcile' | null>(null);
  const [err, setErr] = useState<string | null>(null);

  const refresh = useCallback(() => {
    getMeshState().then(setEnv).catch((e) => setErr(String(e)));
  }, []);

  useEffect(() => {
    refresh();
    const close = openMeshWS(refresh);
    return close;
  }, [refresh]);

  const ctxValue = useMemo(() => ({ refresh }), [refresh]);

  async function act(which: 'apply' | 'reconcile') {
    setBusy(which);
    setErr(null);
    try {
      await (which === 'apply' ? applyMesh() : reconcileMesh());
    } catch (e) {
      setErr(String(e));
    } finally {
      setBusy(null);
    }
  }

  // Three-state precedence matches the firewall layout: drift > pending >
  // in-sync. See firewall/layout.tsx FirewallStateChip for the vocabulary.
  const drift = env?.state.drift ?? false;
  const pending = env?.state.pending ?? false;
  const status: 'drift' | 'pending' | 'in-sync' = drift ? 'drift' : pending ? 'pending' : 'in-sync';
  const syncColor =
    status === 'drift' ? '#facc15' : status === 'pending' ? ACCENT : '#4ade80';
  const syncLabel = status === 'in-sync' ? 'IN SYNC' : status.toUpperCase();

  return (
    <PageShell>
      <PageHeader
        icon={GitBranch}
        title="MESH"
        right={
          env ? (
            <>
              <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                <Badge color={syncColor}>{syncLabel}</Badge>
                <span style={{ color: DIM, fontSize: 9, fontFamily: MONO }}>
                  {env.state.lastApplied
                    ? `applied ${new Date(env.state.lastApplied).toLocaleTimeString()}`
                    : 'never applied'}
                </span>
              </div>
              <Btn variant="primary" small disabled={busy !== null} onClick={() => act('apply')}>
                {busy === 'apply' ? 'APPLYING…' : 'APPLY'}
              </Btn>
              <Btn small disabled={busy !== null} onClick={() => act('reconcile')}>
                {busy === 'reconcile' ? 'RECONCILING…' : 'RECONCILE'}
              </Btn>
            </>
          ) : undefined
        }
      />
      {env && (
        <StatusStrip>
          <span>
            login server: <Tok>{env.loginServer}</Tok> · user: <Tok>{env.defaultUser}</Tok> · backend:{' '}
            <Tok>{backendWord(env.backend)}</Tok>
          </span>
          {err && <span style={{ color: '#f87171', fontSize: 10 }}>{err}</span>}
        </StatusStrip>
      )}
      {env?.backend === 'mock' && (
        <div
          style={{
            padding: '10px 20px',
            borderBottom: `1px solid ${HAIR}`,
            flexShrink: 0,
          }}
        >
          <Hint warn>
            ⚠ The mesh coordinator is in mock mode (file-backed), explicitly selected by{' '}
            <Tok>RASPUTIN_MESH_BACKEND=mock</Tok>. Enrollments and tailnet addresses shown here are SIMULATED — they
            are generated from the node id, not obtained from a tailnet. See wiki{' '}
            <Tok>design/control-plane/mesh.md §2</Tok>.
          </Hint>
        </div>
      )}
      {env?.backend === 'unavailable' && (
        <div
          style={{
            padding: '10px 20px',
            borderBottom: `1px solid ${HAIR}`,
            flexShrink: 0,
          }}
        >
          <Hint warn>
            ⚠ No mesh backend is configured on this controlplane, so enroll and device listing will fail. Nothing is
            being simulated in its place — set <Tok>RASPUTIN_HEADSCALE_URL</Tok> +{' '}
            <Tok>RASPUTIN_HEADSCALE_API_KEY</Tok> for an external mesh coordinator, or install the docker CLI for the
            self-hosted one. See wiki <Tok>design/control-plane/mesh.md §2</Tok>.
          </Hint>
        </div>
      )}
      <PageTabs label="Mesh" tabs={TABS} />
      <div style={{ flex: 1, overflowY: 'auto', padding: '16px 20px' }}>
        <MeshStateContext.Provider value={ctxValue}>{children}</MeshStateContext.Provider>
      </div>
    </PageShell>
  );
}
