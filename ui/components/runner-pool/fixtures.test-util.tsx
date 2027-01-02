// Shared fixtures for the runner pool component tests (geekdojo/geekdojo-brain#1233).
// Import the DOM first in each test file; this module only builds data and
// event helpers.
import { act } from 'react';
import { ME_NONE } from '../../test/me-fixtures';
import { settle } from '../../test/dom';
import type { CurrentUser } from '../../lib/auth';
import { OPERATIONS, type OperationName } from '../../lib/operations.gen';
import type {
  App,
  GitHubAppStatus,
  GitHubDiscovery,
  GitHubSetupStatements,
  Job,
  Node,
  RunnerPoolCandidate,
  RunnerPoolReach,
  RunnerPoolView,
} from '../../lib/types';

export const NEEDLE = 'MIIEpQIBAAKCAQEAuiNEEDLE1233';
export const KEY = `-----BEGIN RSA PRIVATE KEY-----\n${NEEDLE}\n-----END RSA PRIVATE KEY-----\n`;
export const APP = '01J9ZK3Q0M8X7Y6W5V4T3S2R3A';
export const BMC_SENTENCE = "Node pi-bmc is the cluster's BMC host, so it cannot also be one of its boards.";
/** A3's coordinatorExclusion for the BMC host, as main's api words it. */
export const BMC_COORDINATOR_SENTENCE = "Node pi-bmc is the cluster's BMC host, so the runner pool's coordinator cannot run on it.";

export function meWith(ops: readonly OperationName[]): CurrentUser {
  return { ...ME_NONE, operations: ops.map((name) => ({ no: OPERATIONS[name].no, name })) };
}

export const OWNER_OPS: OperationName[] = [
  'apps.read',
  'catalog.install',
  'app.set_secret',
  'runner_pool.set_members',
  'runner_pool.set_network',
  'runner_pool.set_limit',
  'app.deploy',
  'nodes.read',
];

export const STATEMENTS: GitHubSetupStatements = {
  privateApp: 'API-PRIVATE: The GitHub App must be private.',
  privateAppDoc: { title: 'API-DOC: Making a GitHub App public or private', url: 'https://docs.github.com/private-app' },
  privateGroup: ['API-GROUP-1: the group is owned by the organization.', 'API-GROUP-2: every repository in it is private.'],
  privateGroupDoc: { title: 'API-DOC: Managing access to self-hosted runners using groups', url: 'https://docs.github.com/runner-groups' },
  publicGroup: ['API-PUBLIC-GROUP: restricted to selected workflows.'],
  forkPullRequests: 'API-FORK: a pull request from a fork of a public repository never runs on a node.',
  forkPullRequestsDoc: { title: 'Enabling workflows for forks of private repositories', url: 'https://docs.github.com/forks' },
  publicNotYet: 'API-PUBLIC-NOT-YET: this release does not run public repositories.',
  targeting: {
    exactName: 'API-EXACT: a job reaches this pool only by the exact name.',
    publicName: 'API-PUBLIC: a public job uses the -public name.',
    oneArchitecture: 'API-ARCH: this pool runs one architecture.',
  },
};

export const OFF: RunnerPoolReach = { home: false, mesh: false, console: false, homeEntries: [], meshEntries: [], egressEntries: [], egressMode: 'github' };

export function node(id: string, over: Partial<Node> = {}): Node {
  return { id, role: 'compute', hostname: id, agentVersion: '2027.1.1', imageVersion: '2027.1.1', architecture: 'arm64', firstSeen: '2026-12-01T00:00:00Z', lastSeen: '2027-01-01T00:00:00Z', status: 'online', running: [], ...over };
}

export function cand(id: string, over: Partial<RunnerPoolCandidate> = {}): RunnerPoolCandidate {
  return { nodeId: id, hostname: id, architecture: 'arm64', role: 'compute', member: false, ...over };
}

/** The mockup's cluster: six arm64 nodes, two amd64, the BMC host, one unreported, a firewall. */
export const NODES: Node[] = [
  node('pi-01', { firstSeen: '2026-11-01T00:00:00Z' }), // the first to join: the default coordinator
  node('pi-02', { running: [{ kind: 'app', appId: 'g', name: 'grafana' }, { kind: 'app', appId: 'u', name: 'uptime-kuma' }] }),
  node('pi-03'),
  node('pi-04', { running: [{ kind: 'app', appId: 'h', name: 'home-assistant' }] }),
  node('pi-05', { status: 'offline' }),
  node('pi-06'),
  node('pi-bmc', { running: [{ kind: 'bmc-host' }] }),
  node('n100-a', { architecture: 'amd64', running: [{ kind: 'app', appId: 'f', name: 'frigate' }] }),
  node('n100-b', { architecture: 'amd64' }),
  node('pi-new', { architecture: '' }),
  node('fw', { role: 'firewall' }),
];

export const CANDIDATES: RunnerPoolCandidate[] = [
  cand('pi-01'),
  cand('pi-02'),
  cand('pi-03'),
  cand('pi-04'),
  cand('pi-05'),
  cand('pi-06'),
  cand('pi-bmc', { excluded: BMC_SENTENCE, coordinatorExclusion: BMC_COORDINATOR_SENTENCE }),
  cand('n100-a', { architecture: 'amd64' }),
  cand('n100-b', { architecture: 'amd64' }),
  cand('pi-new', { architecture: '', excluded: 'Node pi-new has not reported its architecture.' }),
  cand('fw', { role: 'firewall', excluded: 'Node fw is a firewall node; a runner pool takes compute nodes only.' }),
];

export function discoveryOf(over: Partial<GitHubDiscovery> = {}): GitHubDiscovery {
  return {
    installationId: 4242,
    account: { id: 1, login: 'hollow-pine-labs', type: 'Organization' },
    scope: 'organization',
    found: 'organization_with_runner_groups',
    foundSentence: 'API-FOUND: an organization with runner groups.',
    app: { slug: 'hollow', name: 'Hollow', htmlUrl: '', permissions: { metadata: 'read', organization_self_hosted_runners: 'write' } },
    requiredPermissions: { metadata: 'read', organization_self_hosted_runners: 'write' },
    grantedPermissions: { metadata: 'read', organization_self_hosted_runners: 'write' },
    runnerGroups: [
      { id: 7, name: 'rasputin-private', visibility: 'selected', privateFit: '', publicFit: STATEMENTS.publicNotYet },
      { id: 9, name: 'Default', visibility: 'all', privateFit: 'API-DEFAULT: runner group 9 is the Default group.', publicFit: STATEMENTS.publicNotYet },
    ],
    repositories: null,
    residualPrivilege: { scope: 'organization', message: 'm', docs: [{ title: 'Organization permissions for Self-hosted runners', url: 'https://docs.github.com/perm' }] },
    publicRepositoriesEnabled: false,
    statements: STATEMENTS,
    ...over,
  };
}

/** The preview the api answers for group g. */
export function previewOf(g: number, over: Partial<GitHubDiscovery> = {}): GitHubDiscovery {
  return discoveryOf({
    preview: {
      scope: {},
      members: [
        { id: g * 10 + 1, fullName: `hollow-pine-labs/api-${g}`, private: true, confirmed: false },
        { id: g * 10 + 2, fullName: `hollow-pine-labs/web-${g}`, private: true, confirmed: false },
      ],
      publicRepositories: 0,
    },
    ...over,
  });
}

export function boundStatus(over: Partial<GitHubAppStatus> = {}): GitHubAppStatus {
  return {
    bound: true,
    binding: {
      clientId: 'Iv23liQ7',
      installationId: 4242,
      account: { id: 1, login: 'hollow-pine-labs', type: 'Organization' },
      scope: 'organization',
      repositoryIds: null,
      privateRunnerGroupId: 7,
      publicRunnerGroupId: 0,
      scaleSetName: 'rasputin-arm64',
      generation: 1,
      suspended: false,
    },
    check: { ok: true },
    runsOn: { private: 'rasputin-arm64' },
    statements: STATEMENTS,
    publicRepositoriesEnabled: false,
    ...over,
  };
}

export const UNBOUND: GitHubAppStatus = { bound: false, runsOn: {}, statements: STATEMENTS, publicRepositoriesEnabled: false };

export function viewOf(over: Partial<RunnerPoolView> = {}): RunnerPoolView {
  return {
    appId: APP,
    poolId: 'P',
    arch: 'arm64',
    generation: 1,
    maxRunning: 2,
    reach: OFF,
    members: [
      { nodeId: 'pi-02', hostname: 'pi-02', architecture: 'arm64' },
      { nodeId: 'pi-03', hostname: 'pi-03', architecture: 'arm64' },
    ],
    grant: { granted: true, arches: ['arm64'] },
    homeNetworkWarnings: ['API-HOME-1: jobs reach every device on your home network.'],
    switchExposures: [
      { switch: 'home', opens: 'API-OPENS-HOME', dns: 'API-DNS-HOME' },
      { switch: 'mesh', opens: 'API-OPENS-MESH', dns: 'API-DNS-MESH' },
      { switch: 'console', opens: 'API-OPENS-CONSOLE', dns: 'API-DNS-CONSOLE' },
    ],
    egressModes: [
      { mode: 'github', recommended: true, reaches: 'API-EGRESS-GITHUB' },
      { mode: 'registries', recommended: false, reaches: 'API-EGRESS-REGISTRIES' },
      { mode: 'open', recommended: false, reaches: 'API-EGRESS-OPEN' },
    ],
    ...over,
  };
}

export function appOf(over: Partial<App> = {}): App {
  return {
    id: APP,
    name: 'github-runner-pool',
    composeYaml: '',
    targetNode: 'pi-03',
    lastStatus: 'running',
    createdAt: '2027-01-01T00:00:00Z',
    updatedAt: '2027-01-01T00:00:00Z',
    sourceTile: 'github-runner-pool',
    ...over,
  } as App;
}

export function job(status: Job['status'], error?: string): Job {
  return { id: `job-${Math.random().toString(36).slice(2)}`, kind: 'k', spec: {}, status, createdBy: 'me', createdAt: '', error };
}

/** An answer a test releases when it chooses. */
export function held<T>(): { promise: Promise<T>; resolve: (v: T) => void; reject: (e: unknown) => void } {
  let resolve!: (v: T) => void;
  let reject!: (e: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

export function field<T extends Element>(label: string): T {
  const el = document.body.querySelector(`[aria-label="${label}"]`);
  if (!el) throw new Error(`no field ${label}`);
  return el as T;
}

/** A paste of text into el, as the browser fires it. */
export async function paste(el: Element, text: string): Promise<void> {
  await act(async () => {
    const ev = new window.Event('paste', { bubbles: true, cancelable: true });
    Object.defineProperty(ev, 'clipboardData', { value: { getData: () => text } });
    el.dispatchEvent(ev);
  });
  await settle();
}

/** A drop of a file holding text onto el. */
export async function drop(el: Element, text: string): Promise<void> {
  await act(async () => {
    const ev = new window.Event('drop', { bubbles: true, cancelable: true });
    Object.defineProperty(ev, 'dataTransfer', { value: { files: [{ text: async () => text }] } });
    el.dispatchEvent(ev);
  });
  await settle();
}

export async function blur(el: Element): Promise<void> {
  await act(async () => {
    el.dispatchEvent(new window.Event('focusout', { bubbles: true }));
  });
  await settle();
}

export async function choose(select: HTMLSelectElement, value: string): Promise<void> {
  await act(async () => {
    Object.getOwnPropertyDescriptor(Object.getPrototypeOf(select), 'value')?.set?.call(select, value);
    select.dispatchEvent(new window.Event('change', { bubbles: true }));
  });
  await settle();
}

/** Every text node and attribute value under root, for a needle search. */
export function domText(root: Element = document.body): string {
  const parts: string[] = [];
  const walk = (n: globalThis.Node) => {
    if (n.nodeType === 3) parts.push(n.nodeValue ?? '');
    if (n.nodeType === 1) {
      const el = n as Element;
      for (const a of Array.from(el.attributes)) parts.push(a.value);
      if ('value' in el) parts.push(String((el as HTMLInputElement).value));
    }
    n.childNodes.forEach(walk);
  };
  walk(root);
  return parts.join('\n');
}

/** Clicks a COPY button with a stub clipboard and returns what it copied. */
export async function copied(btn: Element, clickFn: (el: Element) => Promise<void>): Promise<string> {
  let got = '';
  const nav = navigator as unknown as { clipboard?: unknown };
  const real = Object.getOwnPropertyDescriptor(nav, 'clipboard');
  Object.defineProperty(nav, 'clipboard', { configurable: true, value: { writeText: async (v: string) => void (got = v) } });
  try {
    await clickFn(btn);
  } finally {
    if (real) Object.defineProperty(nav, 'clipboard', real);
  }
  return got;
}
