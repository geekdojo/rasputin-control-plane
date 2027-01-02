'use client';

import { Cpu } from 'lucide-react';
import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  deployApp,
  errorSentence,
  getGitHubAppStatus,
  getRunnerPool,
  getRunnerPoolCandidates,
  listApps,
  listNodes,
} from '../../lib/api';
import { useMe } from '../../lib/me-context';
import {
  bindBody,
  boardsSave,
  deployPlan,
  rowsFor,
  setupAccess,
  type DeployInput,
  type DeployStep,
  type SetupAccess,
} from '../../lib/runner-pool';
import type { App, GitHubAppRequest, GitHubAppStatus, Node, RunnerPoolCandidates, RunnerPoolView } from '../../lib/types';
import { Btn, Hint, LinkBtn, PageBody, PageHeader, PageShell, SectionLabel } from '../kit';
import { ConnectStep, connectApi, type ConnectApi } from './ConnectStep';
import { mustSucceed, progressFor, StepList, useDeployRunner, type StepAction } from './DeployProgress';
import { GitHubConnect, ScopeBox, useGitHubConnect } from './GitHubConnect';
import { awaitJob, jobFailure, runOwnerJob, type AwaitJob, type RunOwnerJob } from './jobs';
import { LimitStep } from './LimitStep';
import { NetworkStep } from './NetworkStep';
import { NodePicker } from './NodePicker';
import { RunsOnLines } from './RunsOnLines';

// A runner pool's page, /apps/runner-pool?id=<app> (geekdojo/geekdojo-brain#1233).
// While setup is unfinished (the coordinator has never been deployed) it
// shows the deploy drawer's step list, from the same deployPlan over the
// api's state, with FINISH SETUP, and asks for the key only while Status
// says unbound. Once deployed, setup is finished for good (F-1233-33): the
// page changes the nodes, the job limit, the network and GitHub, and shows
// the runs-on lines.

/** The page's api calls, injected (ARCH-IOC). */
export interface PoolPageApi extends ConnectApi {
  listApps: typeof listApps;
  listNodes: typeof listNodes;
  getRunnerPool: typeof getRunnerPool;
  getRunnerPoolCandidates: typeof getRunnerPoolCandidates;
  getGitHubAppStatus: typeof getGitHubAppStatus;
  deployApp: typeof deployApp;
  awaitJob: AwaitJob;
}

export const poolPageApi: PoolPageApi = {
  ...connectApi,
  listApps,
  listNodes,
  getRunnerPool,
  getRunnerPoolCandidates,
  getGitHubAppStatus,
  deployApp,
  awaitJob,
};

const NO_APP = 'No runner pool app has that ID. Open it from the Apps page.';
const NODE_ACCESS = 'You need the nodes.read permission to choose the nodes. An administrator can give it.';

interface Loaded {
  app: App;
  view: RunnerPoolView;
  status: GitHubAppStatus | null;
  nodes: Node[] | null;
  cands: RunnerPoolCandidates | null;
  candsError: string | null;
}

/** Every read the page renders from, or the sentence saying why it cannot. */
async function readPage(api: PoolPageApi, appId: string, connect: boolean, nodesRead: boolean): Promise<{ loaded: Loaded } | { error: string }> {
  if (!appId) return { error: NO_APP };
  try {
    const app = (await api.listApps()).find((a) => a.id === appId);
    if (!app) return { error: NO_APP };
    const [view, status, nodes, cands] = await Promise.all([
      api.getRunnerPool(appId),
      connect ? api.getGitHubAppStatus(appId) : Promise.resolve(null),
      api.listNodes().catch(() => null),
      nodesRead
        ? api.getRunnerPoolCandidates(appId).then(
            (c) => ({ c, e: null }),
            (e: unknown) => ({ c: null, e: errorSentence(e, 'The nodes could not be read.') }),
          )
        : Promise.resolve({ c: null, e: NODE_ACCESS }),
    ]);
    return { loaded: { app, view, status, nodes, cands: cands.c, candsError: cands.e } };
  } catch (e) {
    return { error: errorSentence(e, 'The runner pool could not be read.') };
  }
}

export function RunnerPoolPage({ appId, api = poolPageApi, runJob = runOwnerJob }: { appId: string; api?: PoolPageApi; runJob?: RunOwnerJob }) {
  const access = setupAccess(useMe());
  const [loaded, setLoaded] = useState<Loaded | null>(null);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(
    () =>
      readPage(api, appId, access.connect, access.nodes).then((r) => {
        if ('error' in r) {
          setError(r.error);
          return;
        }
        setError(null);
        setLoaded(r.loaded);
      }),
    [appId, api, access.connect, access.nodes],
  );

  useEffect(() => {
    void load();
  }, [load]);

  const l = loaded;
  const arch = l ? l.view.arch || l.cands?.poolArch || l.view.grant.arches?.[0] || 'arm64' : 'arm64';
  return (
    <PageShell>
      <PageHeader icon={Cpu} title={l ? `RUNNER POOL — ${l.app.name.toUpperCase()}` : 'RUNNER POOL'} right={<LinkBtn href="/apps" small>BACK TO APPS</LinkBtn>} />
      <PageBody style={{ display: 'flex', flexDirection: 'column', gap: 20 }}>
        {error && <Hint warn>{error}</Hint>}
        {l && !error && !l.app.lastDeployed && (
          <FinishSetup loaded={l} arch={arch} access={access} api={api} runJob={runJob} onChanged={load} />
        )}
        {l && !error && l.app.lastDeployed && (
          <>
            <NodesSection loaded={l} arch={arch} access={access} runJob={runJob} onChanged={load} />
            <LimitStep appId={appId} view={l.view} access={access} runJob={runJob} onChanged={load} />
            <NetworkStep appId={appId} view={l.view} access={access} runJob={runJob} onChanged={load} />
            <ConnectStep appId={appId} arch={arch} status={l.status} access={access} onChanged={load} api={api} />
            {l.status && (
              <section>
                <SectionLabel>RUNS-ON</SectionLabel>
                <RunsOnLines status={l.status} arch={arch} />
              </section>
            )}
          </>
        )}
      </PageBody>
    </PageShell>
  );
}

/** The ticks a page section starts from: the pool's members. */
function memberTicks(l: Loaded): Set<string> {
  return new Set((l.view.members ?? []).map((m) => m.nodeId));
}

function NodesSection({
  loaded: l,
  arch,
  access,
  runJob,
  onChanged,
}: {
  loaded: Loaded;
  arch: string;
  access: SetupAccess;
  runJob: RunOwnerJob;
  onChanged: () => void;
}) {
  const [ticked, setTicked] = useState(() => memberTicks(l));
  const [busy, setBusy] = useState(false);
  const [note, setNote] = useState<{ text: string; warn: boolean } | null>(null);
  const rows = useMemo(() => rowsFor(l.cands?.candidates ?? [], arch), [l.cands, arch]);
  const save = boardsSave(rows, ticked);

  async function submit() {
    setBusy(true);
    setNote(null);
    try {
      const failed = jobFailure(await runJob('runner_pool.set_members', { appId: l.app.id, arch, nodeIds: save.nodeIds }));
      setNote(failed ? { text: failed, warn: true } : { text: 'The nodes were saved.', warn: false });
      if (!failed) onChanged();
    } catch (e) {
      setNote({ text: errorSentence(e, 'The nodes could not be saved.'), warn: true });
    } finally {
      setBusy(false);
    }
  }

  return (
    <section>
      <SectionLabel>NODES</SectionLabel>
      {l.candsError ? (
        <Hint warn>{l.candsError}</Hint>
      ) : (
        <>
          <NodePicker rows={rows} nodes={l.nodes} ticked={ticked} onChange={setTicked} coordinator={l.app.targetNode} disabled={!access.boards || busy} />
          {access.boards && (
            <div style={{ marginTop: 10, display: 'flex', gap: 10, alignItems: 'center', flexWrap: 'wrap' }}>
              <Btn variant="primary" small disabled={busy || !!save.blockedBy || save.nodeIds.length === 0} onClick={submit}>
                SAVE
              </Btn>
              {save.blockedBy && <Hint warn>{`Clear ${save.blockedBy.hostname} to save: ${save.blockedBy.reason}`}</Hint>}
            </div>
          )}
        </>
      )}
      {note && (
        <Hint warn={note.warn} style={{ marginTop: 6 }}>
          {note.text}
        </Hint>
      )}
    </section>
  );
}

/**
 * An interrupted setup: the same step list as the drawer, from deployPlan
 * over the api's state, and one FINISH SETUP click that runs exactly the
 * steps left. The nodes start at the pool's members, and the limit is their
 * count. GitHub is asked for only while Status says unbound.
 */
function FinishSetup({
  loaded: l,
  arch,
  access,
  api,
  runJob,
  onChanged,
}: {
  loaded: Loaded;
  arch: string;
  access: SetupAccess;
  api: PoolPageApi;
  runJob: RunOwnerJob;
  onChanged: () => void;
}) {
  const [ticked, setTicked] = useState(() => memberTicks(l));
  const keyRef = useRef<string | null>(null);
  useEffect(
    () => () => {
      keyRef.current = null;
    },
    [],
  );
  const bound = !!l.status?.bound && !!l.status.binding;
  const discover = useMemo(() => (body: GitHubAppRequest) => api.discoverGitHubApp(l.app.id, body), [api, l.app.id]);
  const conn = useGitHubConnect({ discover, arch, keyRef });
  const runner = useDeployRunner();
  const rows = useMemo(() => rowsFor(l.cands?.candidates ?? [], arch), [l.cands, arch]);

  const input: DeployInput | null = bound
    ? { nodeIds: [...ticked], arch, clientId: l.status!.binding!.clientId, installationId: l.status!.binding!.installationId, selection: null }
    : conn.discovery && conn.selection
      ? { nodeIds: [...ticked], arch, clientId: conn.clientId, installationId: conn.discovery.installationId, selection: conn.selection }
      : null;
  const facts = { app: l.app, status: l.status, pool: l.view };
  const plan: DeployStep[] = deployPlan(input ?? { nodeIds: [...ticked], arch, clientId: '', installationId: 0, selection: null }, facts);
  const r = conn.readiness;
  const githubReady = bound || (r.discovered && !r.refused && r.previewShown && !r.previewRefused);
  const blocked = boardsSave(rows, ticked).blockedBy;
  const can = !!input && githubReady && ticked.size > 0 && !blocked && access.boards && access.limit && !runner.progress?.running;

  function actions(inp: DeployInput): Record<DeployStep, StepAction> {
    const id = l.app.id;
    return {
      install: async () => undefined,
      bind: async () => {
        await api.putGitHubApp(id, bindBody(inp.clientId, inp.installationId, keyRef.current, inp.selection!));
        keyRef.current = null;
      },
      members: async (signal) => mustSucceed(await runJob('runner_pool.set_members', { appId: id, arch: inp.arch, nodeIds: [...inp.nodeIds] }, signal)),
      limit: async (signal) => mustSucceed(await runJob('runner_pool.set_limit', { appId: id, maxRunning: inp.nodeIds.length }, signal)),
      deploy: async (signal) => mustSucceed(await api.awaitJob((await api.deployApp(id)).id, signal)),
    };
  }

  async function finish() {
    if (!input || !can) return;
    await runner.run(plan, actions(input));
    onChanged();
  }

  const coordinator = l.nodes?.find((x) => x.id === l.app.targetNode)?.hostname || l.app.targetNode;
  return (
    <section data-panel="finish-setup" style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
      <SectionLabel>UNFINISHED SETUP</SectionLabel>
      <StepList progress={runner.progress ?? progressFor(plan)} n={ticked.size} coordinator={coordinator} />
      <div>
        <SectionLabel>NODES</SectionLabel>
        {l.candsError ? (
          <Hint warn>{l.candsError}</Hint>
        ) : (
          <NodePicker rows={rows} nodes={l.nodes} ticked={ticked} onChange={setTicked} coordinator={l.app.targetNode} allLabel={`ALL ${arch.toUpperCase()}`} />
        )}
        <Hint style={{ marginTop: 6 }}>{`${ticked.size} ${ticked.size === 1 ? 'node' : 'nodes'}, so up to ${ticked.size} ${ticked.size === 1 ? 'job' : 'jobs'} at once.`}</Hint>
        {blocked && <Hint warn>{`Clear ${blocked.hostname} to finish: ${blocked.reason}`}</Hint>}
      </div>
      {!bound && access.connect && (
        <div>
          <SectionLabel>GITHUB</SectionLabel>
          <GitHubConnect conn={conn} statements={l.status?.statements} />
          <ScopeBox conn={conn} label="FINISH SETUP GIVES THE POOL" />
        </div>
      )}
      <div>
        <Btn variant="primary" disabled={!can} onClick={finish}>
          FINISH SETUP
        </Btn>
      </div>
    </section>
  );
}
