// The runner pool's console decisions (geekdojo/geekdojo-brain#1233), as pure
// functions the deploy drawer and the pool's page render from. Every rule
// they show lives in the api (ARCH-PARITY): the exclusion sentences, the
// statements, the permissions, the found sentence and the runs-on
// expression all arrive in its answers. What is decided here is only what
// the console asks for, when, and in what order.

import { holds, type Me, type OperationName } from './access';
import { defaultDeployTarget } from './deploy-target';
import type {
  GitHubAppRequest,
  GitHubAppStatus,
  GitHubScope,
  Node,
  NodeWorkload,
  RunnerPoolCandidate,
  RunnerPoolReach,
  RunnerPoolView,
} from './types';

// ----- Access ----------------------------------------------------------------

/** What the signed-in person may do on each section of the pool's page. */
export interface SetupAccess {
  connect: boolean;
  boards: boolean;
  nodes: boolean;
  network: boolean;
  limit: boolean;
}

export function setupAccess(me: Me): SetupAccess {
  return {
    connect: holds(me, 'app.set_secret'),
    boards: holds(me, 'runner_pool.set_members'),
    nodes: holds(me, 'nodes.read'),
    network: holds(me, 'runner_pool.set_network'),
    limit: holds(me, 'runner_pool.set_limit'),
  };
}

/** The operations DEPLOY runs, one per step, and the node read the list needs. */
export const DEPLOY_OPERATIONS: readonly OperationName[] = [
  'catalog.install',
  'app.set_secret',
  'runner_pool.set_members',
  'runner_pool.set_limit',
  'app.deploy',
  'nodes.read',
];

/** The operations DEPLOY needs that the signed-in person does not hold. */
export function deployAccess(me: Me): OperationName[] {
  return DEPLOY_OPERATIONS.filter((op) => !holds(me, op));
}

/** The line naming one missing operation. */
export function missingOperationLine(op: OperationName): string {
  return `You need the ${op} permission to deploy. An administrator can give it.`;
}

// ----- The job limit ---------------------------------------------------------

export const LIMIT_MIN = 1;
export const LIMIT_MAX = 64;

export type Limit = { ok: true; n: number } | { ok: false; sentence: string };

/** The limit field as a number of jobs from 1 to 64, or why not. */
export function parseLimit(s: string): Limit {
  const t = s.trim();
  if (!/^-?[0-9]+$/.test(t)) return { ok: false, sentence: `Enter a whole number of jobs from ${LIMIT_MIN} to ${LIMIT_MAX}.` };
  const n = Number(t);
  if (n < LIMIT_MIN || n > LIMIT_MAX) {
    return { ok: false, sentence: `The limit must be from ${LIMIT_MIN} to ${LIMIT_MAX} jobs at once.` };
  }
  return { ok: true, n };
}

// ----- The GitHub selection --------------------------------------------------

/** What the owner chose: the scope, its groups or repositories, and the runs-on name. */
export interface Selection {
  scope: GitHubScope;
  repositoryIds: number[];
  privateRunnerGroupId: number;
  publicRunnerGroupId: number;
  scaleSetName: string;
}

/** True when the selection names a whole binding: a group or repositories, and a name. */
export function selectionComplete(s: Selection | null): s is Selection {
  if (!s || s.scaleSetName.trim() === '') return false;
  return s.scope === 'repository' ? s.repositoryIds.length > 0 : s.privateRunnerGroupId > 0 || s.publicRunnerGroupId > 0;
}

/** A selection's identity, to tell whether a preview or a binding is for it. */
export function selectionKey(s: Selection): string {
  return JSON.stringify([s.scope, [...s.repositoryIds].sort((a, b) => a - b), s.privateRunnerGroupId, s.publicRunnerGroupId, s.scaleSetName.trim()]);
}

function selectionFields(s: Selection): Partial<GitHubAppRequest> {
  const out: Partial<GitHubAppRequest> = { scope: s.scope, scaleSetName: s.scaleSetName.trim() };
  if (s.scope === 'repository') out.repositoryIds = [...s.repositoryIds].sort((a, b) => a - b);
  else {
    if (s.privateRunnerGroupId > 0) out.privateRunnerGroupId = s.privateRunnerGroupId;
    if (s.publicRunnerGroupId > 0) out.publicRunnerGroupId = s.publicRunnerGroupId;
  }
  return out;
}

function identity(clientId: string, installationId: number | undefined, key: string | null | undefined): GitHubAppRequest {
  const out: GitHubAppRequest = { clientId: clientId.trim() };
  if (installationId && installationId > 0) out.installationId = installationId;
  if (key) out.privateKey = key;
  return out;
}

/**
 * The discover body: the App, the installation only when known (the api
 * otherwise takes the bound or the one installation), the key when held, and
 * the selection when complete.
 */
export function discoverBody(clientId: string, installationId: number | undefined, key: string | null | undefined, sel: Selection | null): GitHubAppRequest {
  const out = identity(clientId, installationId, key);
  return selectionComplete(sel) ? { ...out, ...selectionFields(sel) } : out;
}

/**
 * The PUT body, with the discovered installation. It always acknowledges the
 * residual privilege: the button that sends it stands beside the scope and
 * the permissions and is the acknowledgement (Bryce, 2027-01-01: every
 * acknowledgement is one click).
 */
export function bindBody(clientId: string, installationId: number, key: string | null | undefined, sel: Selection): GitHubAppRequest {
  return { ...identity(clientId, installationId, key), ...selectionFields(sel), acknowledgeResidualPrivilege: true };
}

/** The bound selection, for the drift review's keyless discover and for deployPlan. */
export function boundSelection(status: GitHubAppStatus | null | undefined): Selection | null {
  const b = status?.binding;
  if (!status?.bound || !b) return null;
  return {
    scope: b.scope,
    repositoryIds: b.repositoryIds ?? [],
    privateRunnerGroupId: b.privateRunnerGroupId,
    publicRunnerGroupId: b.publicRunnerGroupId,
    scaleSetName: b.scaleSetName,
  };
}

/** 'review' when Status reports a widened group: the page shows who joined before one CONFIRM. */
export function driftAction(status: GitHubAppStatus | null): 'review' | null {
  return status?.bound && status.check && !status.check.ok && status.check.reason === 'group_widened' ? 'review' : null;
}

/** The App's permissions as one line, sorted by name. */
export function permissionList(p: Record<string, string> | null | undefined): string {
  const e = Object.entries(p ?? {}).sort(([a], [b]) => a.localeCompare(b));
  return e.length ? e.map(([k, v]) => `${k} (${v})`).join(', ') : 'none';
}

// ----- The network -----------------------------------------------------------

/** The switches the form holds. */
export interface NetworkForm {
  home: boolean;
  mesh: boolean;
  console: boolean;
  egressMode: string;
}

/**
 * The runner_pool.set_network spec. acknowledgeHomeNetworkWarnings is true
 * exactly when Home goes from off to on: SAVE, whose label names it and which
 * stands next to the warnings, is the acknowledgement.
 */
export function networkBody(appId: string, stored: RunnerPoolReach, form: NetworkForm) {
  return {
    appId,
    reach: { ...stored, home: form.home, mesh: form.mesh, console: form.console, egressMode: form.egressMode },
    acknowledgeHomeNetworkWarnings: form.home && !stored.home,
  };
}

/** SAVE's label: it names each switch being turned on. */
export function networkSaveLabel(stored: RunnerPoolReach, form: NetworkForm): string {
  const on: string[] = [];
  if (form.home && !stored.home) on.push('HOME NETWORK');
  if (form.mesh && !stored.mesh) on.push('MESH');
  if (form.console && !stored.console) on.push('CONSOLE');
  return on.length ? `SAVE — TURN ON ${on.join(' AND ')}` : 'SAVE';
}

const SWITCH_NAMES: [keyof Pick<RunnerPoolReach, 'home' | 'mesh' | 'console'>, string][] = [
  ['home', 'Home network'],
  ['mesh', 'mesh'],
  ['console', 'console'],
];

function joinAnd(words: string[]): string {
  return words.length < 2 ? words.join('') : `${words.slice(0, -1).join(', ')} and ${words[words.length - 1]}`;
}

/**
 * The drawer's one network line, from the reach the api says a new pool
 * starts with (A3). done is the deployed state's wording. Only the switch
 * names and GitHub-only egress are the console's words; any other egress
 * mode is named as the api names it.
 */
export function networkLine(reach: RunnerPoolReach, done: boolean): string {
  const egress = reach.egressMode === 'github' ? 'GitHub only' : `egress ${reach.egressMode}`;
  const off = SWITCH_NAMES.filter(([k]) => !reach[k]).map(([, name]) => name);
  const on = SWITCH_NAMES.filter(([k]) => reach[k]).map(([, name]) => name);
  const parts = [`Network: ${egress}.`];
  if (off.length) parts.push(`${capital(joinAnd(off))} ${done ? (off.length > 1 ? 'are' : 'is') : off.length > 1 ? 'stay' : 'stays'} off.`);
  if (on.length) parts.push(`${capital(joinAnd(on))} ${on.length > 1 ? 'are' : 'is'} on.`);
  if (!done) parts.push("Change them on the pool's page.");
  return parts.join(' ');
}

function capital(s: string): string {
  return s ? s[0].toUpperCase() + s.slice(1) : s;
}

const MACHINE: Record<string, string> = { arm64: 'aarch64', amd64: 'x86_64' };

/**
 * A workflow job that runs on the pool and checks it landed on a node of the
 * pool's architecture. label is the server's runs-on value: the private set's
 * label, or the public set's expression, used verbatim.
 */
export function runsOnYaml(label: string, arch: string): string {
  const machine = MACHINE[arch] ?? arch;
  return ['jobs:', '  build:', `    runs-on: ${label}`, '    steps:', `      - run: test "$(uname -m)" = ${machine}`, ''].join('\n');
}

/** True when the app's pool read shows a grant or a pool: the Apps drawer's RUNNER POOL link. */
export function setupLinkShown(view: RunnerPoolView | null | undefined): boolean {
  return !!view && (view.grant?.granted === true || !!view.poolId);
}

/** The pool's page for appId. */
export function poolPageHref(appId: string): string {
  return `/apps/runner-pool?id=${encodeURIComponent(appId)}`;
}

// ----- Node rows ---------------------------------------------------------------

/** A node row's state: checked, disabled, clear-only (an excluded member), and its reason. */
export interface BoardRow {
  checked: boolean;
  disabled: boolean;
  clearOnly: boolean;
  reason?: string;
}

export function boardRow(c: RunnerPoolCandidate, checked: boolean): BoardRow {
  if (!c.excluded) return { checked, disabled: false, clearOnly: false };
  // An excluded node can be cleared but never ticked: a member that became
  // excluded is shown ticked with its reason until the owner clears it.
  return { checked, disabled: !checked, clearOnly: checked, reason: c.excluded };
}

/** SAVE's node list, and the first ticked node the api would refuse. */
export function boardsSave(
  candidates: RunnerPoolCandidate[],
  checked: ReadonlySet<string>,
): { nodeIds: string[]; blockedBy?: { hostname: string; reason: string } } {
  const nodeIds = candidates.filter((c) => checked.has(c.nodeId)).map((c) => c.nodeId);
  const blocked = candidates.find((c) => checked.has(c.nodeId) && c.excluded);
  return blocked ? { nodeIds, blockedBy: { hostname: blocked.hostname || blocked.nodeId, reason: blocked.excluded! } } : { nodeIds };
}

/** Only compute nodes are listed: the catalog's deploy targets leave the rest out too. */
export function listedCandidates(candidates: readonly RunnerPoolCandidate[]): RunnerPoolCandidate[] {
  return candidates.filter((c) => c.role === 'compute' || (c.member && !c.role));
}

export const RUNNING_UNKNOWN = 'what else runs here is not known';

function workloadWords(w: NodeWorkload): string {
  switch (w.kind) {
    case 'app':
      return w.name ?? '';
    case 'runner-pool-coordinator':
      return `runner pool coordinator ${w.name ?? ''}`.trim();
    case 'runner-pool':
      return `runner pool ${w.name ?? ''}`.trim() + (w.jobRunning ? ' (job running)' : '');
    case 'bmc-host':
      return 'BMC host';
  }
  return '';
}

/**
 * What else runs on a node, for its row: the one reader of Node.running
 * (#1229's field). nodes is the page's GET /api/nodes answer, null when it
 * failed. The api's contract: running is [] for a node it read with nothing
 * else on it ("nothing else"), the list for a node with workloads, and absent
 * for a node it did not read. A failed read, a node missing from it and a
 * node whose running is absent are each unknown, never "nothing else"
 * (F-1233-35).
 */
export function runningText(nodeId: string, nodes: readonly Node[] | null): string {
  const running = nodes?.find((n) => n.id === nodeId)?.running;
  if (!running) return RUNNING_UNKNOWN;
  const words = running.map(workloadWords).filter(Boolean);
  return words.length ? words.join(', ') : 'nothing else';
}

/** True when GET /api/nodes says the node is offline (F-1233-54: never the candidate's status). */
export function nodeOffline(nodeId: string, nodes: readonly Node[] | null): boolean {
  return nodes?.find((n) => n.id === nodeId)?.status === 'offline';
}

// ----- Architecture groups -------------------------------------------------------

/** One architecture the drawer offers, and how many of its nodes can be picked. */
export interface ArchGroup {
  arch: string;
  pickable: number;
}

/**
 * The architectures a pool can take, each with its pickable node count. A
 * pool runs one architecture, and only those the tile runs (F-1233-37):
 * tileArch is the tile's arch, 'both' for either. A node with no reported
 * architecture is in no group.
 */
export function archGroups(candidates: readonly RunnerPoolCandidate[], tileArch: string): ArchGroup[] {
  const counts = new Map<string, number>();
  for (const c of listedCandidates(candidates)) {
    if (!c.architecture || (tileArch !== 'both' && c.architecture !== tileArch)) continue;
    counts.set(c.architecture, (counts.get(c.architecture) ?? 0) + (c.excluded ? 0 : 1));
  }
  return [...counts.entries()].map(([arch, pickable]) => ({ arch, pickable })).sort((a, b) => a.arch.localeCompare(b.arch));
}

/** The architecture with the most pickable nodes; the first by name on a tie. */
export function defaultArch(groups: readonly ArchGroup[]): string {
  let best: ArchGroup | undefined;
  for (const g of groups) if (!best || g.pickable > best.pickable) best = g;
  return best?.arch ?? '';
}

/**
 * The rows the list shows for arch: that architecture's compute nodes. A
 * node that never reported an architecture is in no group and is not listed
 * (TC-1233-54), unless it is already a member, which stays so it can be
 * cleared.
 */
export function rowsFor(candidates: readonly RunnerPoolCandidate[], arch: string): RunnerPoolCandidate[] {
  return listedCandidates(candidates).filter((c) => c.architecture === arch || (!c.architecture && c.member));
}

/**
 * Why nodeId cannot take the pool's coordinator, or undefined when it can:
 * A3's coordinatorExclusion, the sentence the catalog install refuses with
 * (Bryce, 2027-01-01: "keep the bmc host away from the github runners
 * regardless of coordinator or job runner"). The rule and its words are the
 * api's; nothing here decides or copies them.
 */
export function coordinatorRefusal(nodeId: string, candidates: readonly RunnerPoolCandidate[]): string | undefined {
  return candidates.find((x) => x.nodeId === nodeId)?.coordinatorExclusion || undefined;
}

/**
 * The coordinator's default node: the catalog's default deploy target among
 * the targets coordinatorRefusal allows, so it is never the BMC host.
 */
export function defaultCoordinator(targets: readonly Node[], candidates: readonly RunnerPoolCandidate[]): string {
  return defaultDeployTarget(targets.filter((t) => !coordinatorRefusal(t.id, candidates)));
}

/** Every pickable node in rows: ALL's ticks. */
export function pickAll(rows: readonly RunnerPoolCandidate[]): string[] {
  return rows.filter((c) => !c.excluded).map((c) => c.nodeId);
}

// ----- Deploy ------------------------------------------------------------------

/** The five steps DEPLOY runs, in order. */
export type DeployStep = 'install' | 'bind' | 'members' | 'limit' | 'deploy';
export const DEPLOY_STEPS: readonly DeployStep[] = ['install', 'bind', 'members', 'limit', 'deploy'];

/** What DEPLOY sets up. selection is null when the pool's page reuses the binding. */
export interface DeployInput {
  nodeIds: readonly string[];
  arch: string;
  clientId: string;
  installationId: number;
  selection: Selection | null;
}

/** The api's state of the app, read before each run. null app: not created yet. */
export interface DeployFacts {
  app: { id: string; lastDeployed?: string } | null;
  status: GitHubAppStatus | null;
  pool: RunnerPoolView | null;
}

function sameMembers(pool: RunnerPoolView, input: DeployInput): boolean {
  const have = (pool.members ?? []).map((m) => m.nodeId).sort();
  const want = [...input.nodeIds].sort();
  return pool.arch === input.arch && have.length === want.length && have.every((id, i) => id === want[i]);
}

function sameBinding(status: GitHubAppStatus | null, input: DeployInput): boolean {
  const b = status?.binding;
  if (!status?.bound || !b) return false;
  if (!input.selection) return true;
  const bound = boundSelection(status);
  return (
    b.clientId === input.clientId.trim() &&
    b.installationId === input.installationId &&
    !!bound &&
    selectionKey(bound) === selectionKey(input.selection)
  );
}

/**
 * The steps still to run, from the api's facts and never from memory of what
 * was sent. Once the coordinator has been deployed (lastDeployed), setup is
 * finished and nothing is left, whatever was later paused, changed or
 * disconnected (F-1233-33). Otherwise: no app runs all five; a binding of
 * the same App, installation and selection skips the bind; the same members
 * skip set_members; a limit equal to the node count skips set_limit; and the
 * coordinator is always started last.
 */
export function deployPlan(input: DeployInput, facts: DeployFacts): DeployStep[] {
  if (!facts.app) return [...DEPLOY_STEPS];
  if (facts.app.lastDeployed) return [];
  const steps: DeployStep[] = [];
  if (!sameBinding(facts.status, input)) steps.push('bind');
  // A pool with no members has not had its nodes set, and its limit of 0
  // is not N: both steps are left until a node is ticked and they run.
  const none = input.nodeIds.length === 0;
  if (none || !facts.pool || !sameMembers(facts.pool, input)) steps.push('members');
  if (none || !facts.pool || facts.pool.maxRunning !== input.nodeIds.length) steps.push('limit');
  steps.push('deploy');
  return steps;
}

/** What the GitHub part of the drawer shows now, for deployReady. */
export interface GitHubReadiness {
  /** A discover refusal is on screen. */
  refused: boolean;
  /** A discovery answered. */
  discovered: boolean;
  /** A discover is in flight. */
  inFlight: boolean;
  /** A preview for exactly the current selection and name is on screen. */
  previewShown: boolean;
  /** That preview is a PreviewRefusal. */
  previewRefused: boolean;
  /**
   * What the owner has still to choose before a preview can be read: a
   * runner group, a repository or a runs-on name; null once the selection
   * is complete (F-1233-95).
   */
  needs: SelectionNeed | null;
}

export type SelectionNeed = 'group' | 'repositories' | 'name';

/** What sel still lacks for a preview, or null when it is complete or there is none yet. */
export function selectionNeed(sel: Selection | null): SelectionNeed | null {
  // selectionComplete is a type guard; read as a plain boolean so sel keeps its type.
  const complete: boolean = selectionComplete(sel);
  if (!sel || complete) return null;
  if (sel.scaleSetName.trim() === '') return 'name';
  return sel.scope === 'repository' ? 'repositories' : 'group';
}

const NEED_LINES: Record<SelectionNeed, string> = {
  group: 'Choose the runner group the pool runs for.',
  repositories: 'Tick at least one repository for the pool to run for.',
  name: 'Give the pool a runs-on name.',
};

export interface DeployReadyInput {
  missing: readonly OperationName[];
  nodeCount: number;
  maxMembers: number;
  maxMembersSentence: string;
  coordinator: string;
  name: string;
  github: GitHubReadiness;
}

export type Ready = { ready: true } | { ready: false; reason: string };

/**
 * Whether DEPLOY can run, or the one line saying why not. DEPLOY needs every
 * operation, at least one node and no more than the api's maximum, a
 * coordinator, a name, and a preview for exactly the current selection and
 * name that is shown, not in flight and not refused (F-1233-17).
 */
export function deployReady(i: DeployReadyInput): Ready {
  const no = (reason: string): Ready => ({ ready: false, reason });
  if (i.missing.length) return no(missingOperationLine(i.missing[0]));
  if (i.nodeCount === 0) return no('Pick at least one node, then connect GitHub.');
  if (i.nodeCount > i.maxMembers) return no(i.maxMembersSentence);
  if (!i.coordinator) return no("Choose the coordinator's node.");
  if (!i.name.trim()) return no('Name the app.');
  const g = i.github;
  if (g.refused) return no('GitHub refused these details; the reason is above.');
  if (!g.discovered) return no('Connect GitHub to deploy.');
  if (g.needs) return no(NEED_LINES[g.needs]);
  if (g.inFlight || !g.previewShown) return no('Reading what this selection gives the pool…');
  if (g.previewRefused) return no('This selection cannot be deployed; the reason is above.');
  return { ready: true };
}
