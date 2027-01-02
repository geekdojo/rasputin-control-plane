'use client';

import { UploadCloud } from 'lucide-react';
import { useEffect, useMemo, useRef, useState } from 'react';
import {
  ApiError,
  deployApp,
  discoverGitHubAppForTile,
  errorSentence,
  getGitHubAppStatus,
  getNewPoolCandidates,
  getRunnerPool,
  installCatalogApp,
  listApps,
  putGitHubApp,
} from '../../lib/api';
import { holds } from '../../lib/access';
import { deployTargetLabel } from '../../lib/deploy-target';
import { useMe } from '../../lib/me-context';
import {
  archGroups,
  bindBody,
  defaultArch,
  coordinatorRefusal,
  defaultCoordinator,
  deployAccess,
  deployPlan,
  deployReady,
  missingOperationLine,
  networkLine,
  poolPageHref,
  rowsFor,
  type DeployInput,
  type DeployStep,
} from '../../lib/runner-pool';
import type { App, CatalogTile, GitHubAppRequest, GitHubAppStatus, Node, RunnerPoolNewCandidates } from '../../lib/types';
import { ACCENT } from '../ui-theme';
import { Btn, DIM, Drawer, FG, HAIR, Hint, Input, LinkBtn, SectionLabel, Select } from '../kit';
import { mustSucceed, retryLabel, StepList, useDeployRunner, type StepAction } from './DeployProgress';
import { GitHubConnect, ScopeBox, useGitHubConnect } from './GitHubConnect';
import { awaitJob, runOwnerJob, type AwaitJob, type RunOwnerJob } from './jobs';
import { NodePicker } from './NodePicker';
import { RunsOnLines } from './RunsOnLines';

// The GitHub Actions runner pool tile's one drawer (geekdojo/geekdojo-brain#1233;
// Bryce, 2027-01-01: "click the tile, select the nodes for the pool, and
// then click deploy"). The owner picks the nodes and the coordinator's node,
// pastes the App's client ID and key, and clicks DEPLOY once. DEPLOY is the
// enablement and the acceptance of the scope and permissions beside it:
// there is no checkbox before it and no dialog after it. The limit is the
// number of nodes picked, the network stays at the api's defaults, and both
// change later on the pool's page.

/** Where the coordinator's advice points: the owner guide (#1239). */
export const RUNNER_POOL_GUIDE_HREF = 'https://rasputin.geekdojo.com/docs/runner-pool/';

/** The drawer's api calls, injected so a test drives every answer (ARCH-IOC). */
export interface DrawerApi {
  installCatalogApp: typeof installCatalogApp;
  discoverGitHubAppForTile: (tileId: string, body: GitHubAppRequest) => ReturnType<typeof discoverGitHubAppForTile>;
  getNewPoolCandidates: typeof getNewPoolCandidates;
  putGitHubApp: typeof putGitHubApp;
  getGitHubAppStatus: typeof getGitHubAppStatus;
  getRunnerPool: typeof getRunnerPool;
  deployApp: typeof deployApp;
  awaitJob: AwaitJob;
  listApps: typeof listApps;
}

export const drawerApi: DrawerApi = {
  installCatalogApp,
  discoverGitHubAppForTile,
  getNewPoolCandidates,
  putGitHubApp,
  getGitHubAppStatus,
  getRunnerPool,
  deployApp,
  awaitJob,
  listApps,
};

/** True for the tile this drawer sets up: one that requires the runner-pool capability. */
export function isRunnerPoolTile(tile: CatalogTile): boolean {
  return (tile.requires ?? []).includes('tile.runner-pool');
}

const NODE_ACCESS = 'You need the nodes.read permission to choose the nodes. An administrator can give it.';

export function DeployDrawer({
  tile,
  nodes,
  deployTargets,
  onClose,
  api = drawerApi,
  runJob = runOwnerJob,
}: {
  tile: CatalogTile;
  /** The catalog page's GET /api/nodes, kept fresh by its inventory socket. */
  nodes: readonly Node[];
  /** The page's deploy targets for this tile: the coordinator's choices. */
  deployTargets: Node[];
  onClose: () => void;
  api?: DrawerApi;
  runJob?: RunOwnerJob;
}) {
  const me = useMe();
  const missing = deployAccess(me);
  const canReadNodes = holds(me, 'nodes.read');
  const [name, setName] = useState(tile.id);
  const [coordinatorChoice, setCoordinator] = useState('');
  const [cands, setCands] = useState<RunnerPoolNewCandidates | null>(null);
  const [candsError, setCandsError] = useState<string | null>(null);
  const [archChoice, setArch] = useState('');
  const [ticked, setTicked] = useState<Set<string>>(new Set());
  const [unfinished, setUnfinished] = useState<App | null>(null);
  const keyRef = useRef<string | null>(null);
  const appIdRef = useRef<string | null>(null);
  const [appId, setAppId] = useState<string | null>(null);
  const [keyStored, setKeyStored] = useState(false);
  const [deploying, setDeploying] = useState<DeployInput | null>(null);
  const [readError, setReadError] = useState<string | null>(null);
  const [done, setDone] = useState<{ status: GitHubAppStatus | null; error: string | null } | null>(null);
  const runner = useDeployRunner();

  // The key lives only as long as the drawer (and no longer than the PUT).
  useEffect(
    () => () => {
      keyRef.current = null;
    },
    [],
  );

  useEffect(() => {
    let live = true;
    if (canReadNodes) {
      api.getNewPoolCandidates().then(
        (v) => live && setCands(v),
        (e: unknown) => live && setCandsError(e instanceof ApiError && e.status === 403 ? NODE_ACCESS : errorSentence(e, 'The nodes could not be read.')),
      );
    }
    // An unfinished app of this tile: finish it rather than add a second one.
    api.listApps().then(
      (apps) => live && setUnfinished(apps.find((a) => a.sourceTile === tile.id && !a.lastDeployed) ?? null),
      () => live && setUnfinished(null),
    );
    return () => {
      live = false;
    };
  }, [api, canReadNodes, tile.id]);

  const candidates = useMemo(() => cands?.candidates ?? [], [cands]);
  const groups = useMemo(() => archGroups(candidates, tile.arch), [candidates, tile.arch]);
  const arch = archChoice || defaultArch(groups);
  const rows = useMemo(() => rowsFor(candidates, arch), [candidates, arch]);
  const coordinator = coordinatorChoice || defaultCoordinator(deployTargets, candidates);

  const discover = useMemo(() => (body: GitHubAppRequest) => api.discoverGitHubAppForTile(tile.id, body), [api, tile.id]);
  const conn = useGitHubConnect({ discover, arch: arch || 'arm64', keyRef });

  const n = ticked.size;
  const maxMembers = cands?.maxMembers ?? 64;
  const ready = deployReady({
    missing,
    nodeCount: n,
    maxMembers,
    maxMembersSentence: cands?.maxMembersSentence ?? '',
    coordinator,
    name,
    github: conn.readiness,
  });
  const coordinatorHost = (id: string) => nodes.find((x) => x.id === id)?.hostname || id;
  const hostOf = (id: string) => candidates.find((c) => c.nodeId === id)?.hostname || id;

  function chooseArch(a: string) {
    setArch(a);
    setTicked(new Set());
  }

  function actions(inp: DeployInput): Record<DeployStep, StepAction> {
    const id = () => appIdRef.current ?? '';
    return {
      install: async () => {
        const app = await api.installCatalogApp(tile.id, { targetNode: coordinator, name: name.trim() });
        appIdRef.current = app.id;
        setAppId(app.id);
      },
      bind: async () => {
        await api.putGitHubApp(id(), bindBody(inp.clientId, inp.installationId, keyRef.current, inp.selection!));
        // Stored: the browser no longer holds it, and no later call carries it.
        keyRef.current = null;
        setKeyStored(true);
      },
      members: async (signal) => mustSucceed(await runJob('runner_pool.set_members', { appId: id(), arch: inp.arch, nodeIds: [...inp.nodeIds] }, signal)),
      limit: async (signal) => mustSucceed(await runJob('runner_pool.set_limit', { appId: id(), maxRunning: inp.nodeIds.length }, signal)),
      deploy: async (signal) => mustSucceed(await api.awaitJob((await api.deployApp(id())).id, signal)),
    };
  }

  async function deploy() {
    if (!ready.ready || !conn.discovery || !conn.selection) return;
    const inp: DeployInput = {
      nodeIds: rows.filter((c) => ticked.has(c.nodeId)).map((c) => c.nodeId),
      arch,
      clientId: conn.clientId,
      installationId: conn.discovery.installationId,
      selection: conn.selection,
    };
    setDeploying(inp);
    setReadError(null);
    let plan: DeployStep[];
    const id = appIdRef.current;
    if (!id) {
      plan = deployPlan(inp, { app: null, status: null, pool: null });
    } else {
      // Carrying on is decided from the api's state, never from what was sent.
      try {
        const [apps, status, pool] = await Promise.all([api.listApps(), api.getGitHubAppStatus(id), api.getRunnerPool(id)]);
        plan = deployPlan(inp, { app: apps.find((a) => a.id === id) ?? null, status, pool });
      } catch (e) {
        setReadError(errorSentence(e, 'The app could not be read, so the setup cannot carry on yet.'));
        return;
      }
    }
    if (!(await runner.run(plan, actions(inp)))) return;
    const finished = appIdRef.current ?? '';
    api.getGitHubAppStatus(finished).then(
      (status) => setDone({ status, error: null }),
      (e: unknown) => setDone({ status: null, error: errorSentence(e, 'The runs-on line could not be read; the pool page shows it.') }),
    );
  }

  const progress = runner.progress;
  const running = !!progress?.running;
  const failed = progress?.failed ?? null;
  const formShown = !appId && !running;
  const inp = deploying;
  const label = (id: string) => coordinatorHost(id);

  return (
    <Drawer title={tile.name.toUpperCase()} icon={tile.icon} onClose={onClose}>
      <div style={{ flex: 1, overflowY: 'auto', padding: '14px 20px', display: 'flex', flexDirection: 'column', gap: 12 }}>
        {done && inp ? (
          <DoneState name={name.trim()} inp={inp} done={done} reach={cands?.reach ?? null} />
        ) : formShown ? (
          <>
            <p style={{ color: FG, fontSize: 11, lineHeight: 1.6, margin: 0 }}>{tile.tagline}</p>
            <Input value={name} onChange={(e) => setName(e.target.value)} aria-label="Instance name" title="Instance name — must be unique" />
            {unfinished && (
              <Hint warn>
                {`${unfinished.name} from this tile is not set up yet. `}
                <a href={poolPageHref(unfinished.id)} style={{ color: ACCENT }}>
                  Finish it on its page ↗
                </a>
              </Hint>
            )}
            {missing.map((op) => (
              <Hint key={op} warn>
                {missingOperationLine(op)}
              </Hint>
            ))}

            <div>
              <SectionLabel>COORDINATOR</SectionLabel>
              <Select value={coordinator} onChange={(e) => setCoordinator(e.target.value)} aria-label="Coordinator node">
                {deployTargets.map((t) => (
                  <option key={t.id} value={t.id} disabled={!!coordinatorRefusal(t.id, candidates)}>
                    {deployTargetLabel(t)}
                  </option>
                ))}
              </Select>
              {deployTargets.map((t) => {
                const why = coordinatorRefusal(t.id, candidates);
                return why ? (
                  <div key={t.id} data-coordinator-refused={t.id}>
                    <Hint style={{ marginTop: 5 }}>{why}</Hint>
                  </div>
                ) : null;
              })}
              <Hint style={{ marginTop: 5 }}>
                For higher security, give the coordinator a node of its own.{' '}
                <a href={RUNNER_POOL_GUIDE_HREF} target="_blank" rel="noreferrer" style={{ color: ACCENT }}>
                  Guide ↗
                </a>
              </Hint>
            </div>

            <div>
              <SectionLabel style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                NODES
                {groups.length > 1 && (
                  <span role="group" aria-label="Architecture" style={{ marginLeft: 'auto', display: 'inline-flex', gap: 4 }}>
                    {groups.map((g) => (
                      <Btn key={g.arch} small variant={g.arch === arch ? 'primary' : 'default'} aria-pressed={g.arch === arch} onClick={() => chooseArch(g.arch)}>
                        {`${g.arch.toUpperCase()} · ${g.pickable}`}
                      </Btn>
                    ))}
                  </span>
                )}
              </SectionLabel>
              {!canReadNodes ? (
                <Hint warn>{NODE_ACCESS}</Hint>
              ) : candsError ? (
                <Hint warn>{candsError}</Hint>
              ) : cands ? (
                <>
                  <NodePicker
                    rows={rows}
                    nodes={nodes}
                    ticked={ticked}
                    onChange={setTicked}
                    coordinator={coordinator}
                    allLabel={arch ? `ALL ${arch.toUpperCase()}` : undefined}
                  />
                  <Hint style={{ marginTop: 6 }}>{`${n} ${n === 1 ? 'node' : 'nodes'}, so up to ${n} ${n === 1 ? 'job' : 'jobs'} at once.`}</Hint>
                  {n > maxMembers && <Hint warn>{cands.maxMembersSentence}</Hint>}
                </>
              ) : (
                <Hint>Reading the nodes…</Hint>
              )}
            </div>

            <div>
              <SectionLabel>GITHUB</SectionLabel>
              <GitHubConnect conn={conn} statements={cands?.statements} />
            </div>
            <ScopeBox conn={conn} label="DEPLOY GIVES THE POOL" />
            {cands && <Hint>{networkLine(cands.reach, false)}</Hint>}
          </>
        ) : (
          inp && (
            <>
              <Summary label="COORDINATOR" value={label(coordinator)} />
              <Summary
                label="NODES"
                value={`${inp.nodeIds.map(hostOf).join(', ')} · ${inp.arch} · up to ${inp.nodeIds.length} ${inp.nodeIds.length === 1 ? 'job' : 'jobs'}`}
              />
              {conn.discovery && <Summary label="GITHUB" value={`${conn.discovery.account.login} · ${inp.selection?.scaleSetName ?? ''}`} />}
            </>
          )
        )}
        {progress && !done && inp && (
          <div>
            <SectionLabel style={{ marginTop: 8 }}>{failed ? 'DEPLOY STOPPED' : 'DEPLOYING'}</SectionLabel>
            <StepList progress={progress} n={inp.nodeIds.length} coordinator={label(coordinator)} />
            {failed && keyStored && <Hint style={{ marginTop: 6 }}>The key is already stored, so RETRY does not ask for it again.</Hint>}
            {failed && appId && (
              <Hint style={{ marginTop: 6 }}>
                {"Nothing runs yet: the coordinator isn't started. If you close this, finish it from the pool's page: "}
                <a href={poolPageHref(appId)} style={{ color: ACCENT }}>
                  {`${name.trim()} ↗`}
                </a>
              </Hint>
            )}
          </div>
        )}
        {readError && <Hint warn>{readError}</Hint>}
      </div>

      <div style={{ borderTop: `1px solid ${HAIR}`, padding: '12px 20px', display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap' }}>
        {done && appId ? (
          <>
            <LinkBtn href={poolPageHref(appId)} variant="primary">
              {"OPEN THE POOL'S PAGE"}
            </LinkBtn>
            <Btn onClick={onClose}>CLOSE</Btn>
          </>
        ) : running ? (
          <Btn variant="primary" disabled>
            <UploadCloud size={11} /> DEPLOYING…
          </Btn>
        ) : failed && inp ? (
          <>
            <Btn variant="primary" disabled={!ready.ready} onClick={deploy}>
              {`↻ ${retryLabel(failed.step, inp.nodeIds.length, label(coordinator))}`}
            </Btn>
            {!ready.ready && <Hint>{ready.reason}</Hint>}
          </>
        ) : (
          <>
            <Btn variant="primary" disabled={!ready.ready} onClick={deploy}>
              <UploadCloud size={11} /> DEPLOY
            </Btn>
            <Hint>{ready.ready ? 'Accepts the permissions and scope above.' : ready.reason}</Hint>
          </>
        )}
      </div>
    </Drawer>
  );
}

function Summary({ label, value }: { label: string; value: string }) {
  return (
    <SectionLabel style={{ display: 'flex', gap: 8 }}>
      {label}
      <span style={{ marginLeft: 'auto', color: FG, letterSpacing: '0.04em' }}>{value}</span>
    </SectionLabel>
  );
}

function DoneState({
  name,
  inp,
  done,
  reach,
}: {
  name: string;
  inp: DeployInput;
  done: { status: GitHubAppStatus | null; error: string | null };
  reach: RunnerPoolNewCandidates['reach'] | null;
}) {
  const k = inp.nodeIds.length;
  return (
    <div data-panel="done" style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
      <div style={{ display: 'grid', gridTemplateColumns: '16px 1fr', gap: 8, fontSize: 10, color: FG }}>
        <span style={{ color: '#4ade80', textAlign: 'center' }}>✓</span>
        <span>{`Deployed ${name}: ${k} ${inp.arch} ${k === 1 ? 'node' : 'nodes'}, up to ${k} ${k === 1 ? 'job' : 'jobs'} at once.`}</span>
      </div>
      <Hint>No worker runs while no job is waiting.</Hint>
      {done.status && <RunsOnLines status={done.status} arch={inp.arch} />}
      {done.error && <Hint warn>{done.error}</Hint>}
      {reach && <Hint style={{ color: DIM }}>{networkLine(reach, true)}</Hint>}
    </div>
  );
}
