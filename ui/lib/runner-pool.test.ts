import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { ME_NONE } from '../test/me-fixtures';
import type { CurrentUser } from './auth';
import { OPERATIONS, type OperationName } from './operations.gen';
import {
  archGroups,
  bindBody,
  boardRow,
  boardsSave,
  coordinatorRefusal,
  defaultArch,
  defaultCoordinator,
  DEPLOY_OPERATIONS,
  deployAccess,
  deployPlan,
  deployReady,
  discoverBody,
  driftAction,
  networkBody,
  networkLine,
  networkSaveLabel,
  parseLimit,
  pickAll,
  rowsFor,
  RUNNING_UNKNOWN,
  runningText,
  runsOnYaml,
  selectionComplete,
  selectionNeed,
  setupAccess,
  setupLinkShown,
  type DeployFacts,
  type DeployInput,
  type DeployReadyInput,
  type Selection,
} from './runner-pool';
import type { GitHubAppStatus, Node, RunnerPoolCandidate, RunnerPoolReach, RunnerPoolView } from './types';

// The runner pool's console decisions (geekdojo/geekdojo-brain#1233).

function meWith(...ops: OperationName[]): CurrentUser {
  return { ...ME_NONE, operations: ops.map((name) => ({ no: OPERATIONS[name].no, name })) };
}

const OFF: RunnerPoolReach = { home: false, mesh: false, console: false, homeEntries: [], meshEntries: [], egressEntries: [], egressMode: 'github' };

function viewOf(over: Partial<RunnerPoolView> = {}): RunnerPoolView {
  return {
    appId: 'A',
    poolId: 'P',
    arch: 'arm64',
    generation: 1,
    maxRunning: 2,
    reach: OFF,
    members: [
      { nodeId: 'n1', hostname: 'pi-1', architecture: 'arm64' },
      { nodeId: 'n2', hostname: 'pi-2', architecture: 'arm64' },
    ],
    grant: { granted: true, arches: ['arm64'] },
    homeNetworkWarnings: [],
    switchExposures: [],
    egressModes: [],
    ...over,
  };
}

function cand(over: Partial<RunnerPoolCandidate>): RunnerPoolCandidate {
  return { nodeId: 'n', hostname: 'h', architecture: 'arm64', role: 'compute', member: false, ...over };
}

const SEL: Selection = { scope: 'organization', repositoryIds: [], privateRunnerGroupId: 7, publicRunnerGroupId: 0, scaleSetName: 'rasputin-arm64' };

function status(over: Partial<NonNullable<GitHubAppStatus['binding']>> = {}): GitHubAppStatus {
  return {
    bound: true,
    binding: {
      clientId: 'Iv23li1',
      installationId: 42,
      account: { id: 1, login: 'octo-org', type: 'Organization' },
      scope: 'organization',
      repositoryIds: null,
      privateRunnerGroupId: 7,
      publicRunnerGroupId: 0,
      scaleSetName: 'rasputin-arm64',
      generation: 1,
      suspended: false,
      ...over,
    },
    check: { ok: true },
    runsOn: { private: 'rasputin-arm64' },
    statements: undefined as never,
    publicRepositoriesEnabled: false,
  };
}

describe('runner pool decisions', () => {
  // TC-1233-28
  test('parseLimit accepts 1 to 64 and refuses the rest with a sentence', () => {
    for (const s of ['0', '-1', '1.5', '65', '', 'abc']) {
      const r = parseLimit(s);
      assert.equal(r.ok, false, s);
      if (!r.ok) assert.match(r.sentence, /^[A-Z].*\.$/, s);
    }
    assert.deepEqual(parseLimit('1'), { ok: true, n: 1 });
    assert.deepEqual(parseLimit('64'), { ok: true, n: 64 });
  });

  // TC-1233-31 (the decisions; the rendered controls are in the component tests)
  test('deployAccess names each missing operation DEPLOY needs, and setupAccess follows the operations held', () => {
    assert.deepEqual(DEPLOY_OPERATIONS, ['catalog.install', 'app.set_secret', 'runner_pool.set_members', 'runner_pool.set_limit', 'app.deploy', 'nodes.read']);
    assert.deepEqual(deployAccess(meWith(...DEPLOY_OPERATIONS)), []);
    for (const op of DEPLOY_OPERATIONS) {
      assert.deepEqual(deployAccess(meWith(...DEPLOY_OPERATIONS.filter((o) => o !== op))), [op], op);
    }
    assert.deepEqual(deployAccess(meWith('apps.read')), [...DEPLOY_OPERATIONS]);
    assert.deepEqual(setupAccess(meWith('apps.read')), { connect: false, boards: false, nodes: false, network: false, limit: false });
    assert.deepEqual(
      setupAccess(meWith('app.set_secret', 'runner_pool.set_members', 'nodes.read', 'runner_pool.set_network', 'runner_pool.set_limit')),
      { connect: true, boards: true, nodes: true, network: true, limit: true },
    );
  });

  // TC-1233-35 (the body for each Home transition and SAVE's label)
  test('networkBody acknowledges Home exactly when it goes from off to on', () => {
    const on = { ...OFF, home: true };
    const form = (home: boolean) => ({ home, mesh: false, console: false, egressMode: 'github' });
    assert.equal(networkBody('A', OFF, form(true)).acknowledgeHomeNetworkWarnings, true);
    assert.equal(networkBody('A', OFF, form(false)).acknowledgeHomeNetworkWarnings, false);
    assert.equal(networkBody('A', on, form(true)).acknowledgeHomeNetworkWarnings, false);
    assert.equal(networkBody('A', on, form(false)).acknowledgeHomeNetworkWarnings, false);
    assert.deepEqual(networkBody('A', OFF, form(true)).reach, { ...OFF, home: true });
    assert.equal(networkSaveLabel(OFF, form(true)), 'SAVE — TURN ON HOME NETWORK');
    assert.equal(networkSaveLabel(on, form(true)), 'SAVE');
  });

  // TC-1233-27 (the drawer's network line, from A3's reach)
  test('networkLine states the defaults from the reach the api sends', () => {
    assert.equal(networkLine(OFF, false), "Network: GitHub only. Home network, mesh and console stay off. Change them on the pool's page.");
    assert.equal(networkLine(OFF, true), 'Network: GitHub only. Home network, mesh and console are off.');
    assert.equal(networkLine({ ...OFF, mesh: true, egressMode: 'open' }, true), 'Network: egress open. Home network and console are off. Mesh is on.');
  });

  // TC-1233-37 (the text; the clipboard is in the component tests)
  test('runsOnYaml uses the server label verbatim and checks the machine', () => {
    assert.match(runsOnYaml('rp', 'arm64'), /runs-on: rp\n[\s\S]*= aarch64\n/);
    assert.match(runsOnYaml('rp', 'amd64'), /= x86_64\n/);
    const expr = "${{ github.event_name == 'push' && 'rp-public' || 'ubuntu-latest' }}";
    assert.ok(runsOnYaml(expr, 'arm64').includes(`runs-on: ${expr}\n`));
  });

  // TC-1233-38 (the decision)
  test('setupLinkShown follows the pool read, not the catalog', () => {
    assert.equal(setupLinkShown(viewOf()), true);
    assert.equal(setupLinkShown(viewOf({ poolId: undefined })), true);
    assert.equal(setupLinkShown(viewOf({ poolId: 'P', grant: { granted: false } })), true);
    assert.equal(setupLinkShown(viewOf({ poolId: undefined, grant: { granted: false } })), false);
    assert.equal(setupLinkShown(null), false);
  });

  // TC-1233-47 (c) (the row and SAVE decisions)
  test('an excluded member is clear-only and blocks SAVE; an excluded non-member is disabled', () => {
    const a = cand({ nodeId: 'A', hostname: 'pi-a', member: true, excluded: "Node A is the cluster's BMC host, so it cannot also be one of its boards." });
    const b = cand({ nodeId: 'B', hostname: 'pi-b', member: true });
    const d = cand({ nodeId: 'D', hostname: 'pi-d', excluded: 'Node D is an amd64 node; this pool runs arm64.' });
    assert.deepEqual(boardRow(a, true), { checked: true, disabled: false, clearOnly: true, reason: a.excluded });
    assert.deepEqual(boardRow(a, false), { checked: false, disabled: true, clearOnly: false, reason: a.excluded });
    assert.deepEqual(boardRow(b, true), { checked: true, disabled: false, clearOnly: false });
    assert.equal(boardRow(d, false).disabled, true);
    assert.deepEqual(boardsSave([a, b, d], new Set(['A', 'B'])), { nodeIds: ['A', 'B'], blockedBy: { hostname: 'pi-a', reason: a.excluded } });
    assert.deepEqual(boardsSave([a, b, d], new Set(['B'])), { nodeIds: ['B'] });
  });

  test('discover and bind bodies carry the installation only when known, the selection only when complete, and bind always acknowledges', () => {
    assert.deepEqual(discoverBody(' c ', undefined, undefined, null), { clientId: 'c' });
    assert.deepEqual(discoverBody('c', 42, 'K', SEL), { clientId: 'c', installationId: 42, privateKey: 'K', scope: 'organization', scaleSetName: 'rasputin-arm64', privateRunnerGroupId: 7 });
    assert.equal(selectionComplete({ ...SEL, privateRunnerGroupId: 0 }), false);
    assert.equal(selectionComplete({ ...SEL, scaleSetName: ' ' }), false);
    assert.equal(selectionComplete({ ...SEL, scope: 'repository' }), false);
    assert.deepEqual(bindBody('c', 42, null, { ...SEL, scope: 'repository', repositoryIds: [12, 11] }), {
      clientId: 'c',
      installationId: 42,
      scope: 'repository',
      scaleSetName: 'rasputin-arm64',
      repositoryIds: [11, 12],
      acknowledgeResidualPrivilege: true,
    });
  });

  test('driftAction reviews a widened group only', () => {
    const st = (check: GitHubAppStatus['check']): GitHubAppStatus => ({ ...status(), check });
    assert.equal(driftAction(st({ ok: false, code: 'github_scope_refused', reason: 'group_widened' })), 'review');
    assert.equal(driftAction(st({ ok: false, code: 'github_scope_refused', reason: 'group_missing' })), null);
    assert.equal(driftAction(st({ ok: true })), null);
    assert.equal(driftAction(null), null);
  });

  // TC-1233-55
  test('runningText says what else runs, and keeps unknown apart from empty', () => {
    const node = (running?: Node['running']): Node => ({ id: 'n1', role: 'compute', hostname: 'pi-1', agentVersion: '', firstSeen: '', lastSeen: '', status: 'online', running });
    assert.equal(runningText('n1', [node([])]), 'nothing else');
    assert.equal(runningText('n1', [node([{ kind: 'app', appId: 'a', name: 'grafana' }])]), 'grafana');
    assert.equal(runningText('n1', [node([{ kind: 'runner-pool-coordinator', appId: 'p', name: 'ci' }])]), 'runner pool coordinator ci');
    assert.equal(runningText('n1', [node([{ kind: 'runner-pool', appId: 'p', name: 'ci' }])]), 'runner pool ci');
    assert.equal(runningText('n1', [node([{ kind: 'runner-pool', appId: 'p', name: 'ci', jobRunning: true }])]), 'runner pool ci (job running)');
    assert.equal(runningText('n1', [node([{ kind: 'bmc-host' }])]), 'BMC host');
    assert.equal(
      runningText('n1', [node([{ kind: 'app', name: 'grafana' }, { kind: 'app', name: 'uptime-kuma' }, { kind: 'bmc-host' }])]),
      'grafana, uptime-kuma, BMC host',
    );
    // Unknown, never "nothing else": running absent, the node missing, the read failed.
    assert.equal(runningText('n1', [node(undefined)]), RUNNING_UNKNOWN);
    assert.equal(runningText('n1', [{ ...node([]), id: 'other' }]), RUNNING_UNKNOWN);
    assert.equal(runningText('n1', null), RUNNING_UNKNOWN);
    assert.notEqual(RUNNING_UNKNOWN, 'nothing else');
  });

  // TC-1233-65: the coordinator is never the BMC host (Bryce, 2027-01-01:
  // "keep the bmc host away from the github runners regardless of
  // coordinator or job runner"). coordinatorRefusal answers A3's
  // coordinatorExclusion verbatim, and the default passes over it.
  test('coordinatorRefusal is A3 coordinatorExclusion, and defaultCoordinator never lands on a refused node', () => {
    const at = (id: string): Node => ({ id, role: 'compute', hostname: id, agentVersion: '', firstSeen: '2027-01-01T00:00:00Z', lastSeen: '', status: 'online' });
    const API_BMC = 'API-BMC: whatever the api says about its BMC host as the coordinator.';
    const API_FORMER = 'API-FORMER: whatever the api says about a former BMC host.';
    const bmc = cand({ nodeId: 'bmc-host', excluded: 'API-BMC-BOARD: the board sentence.', coordinatorExclusion: API_BMC });
    const former = cand({ nodeId: 'former', excluded: API_FORMER, coordinatorExclusion: API_FORMER });
    // A board refusal alone is not a coordinator refusal: the UI reads only coordinatorExclusion.
    const boardOnly = cand({ nodeId: 'b', excluded: 'API-BOARD-ONLY: refused as a board.' });
    const cands = [cand({ nodeId: 'n1' }), bmc, former, boardOnly, cand({ nodeId: 'n2' })];
    assert.equal(coordinatorRefusal('bmc-host', cands), API_BMC);
    assert.equal(coordinatorRefusal('former', cands), API_FORMER);
    for (const id of ['n1', 'n2', 'b', 'missing']) assert.equal(coordinatorRefusal(id, cands), undefined, id);
    assert.equal(coordinatorRefusal('n1', [cand({ nodeId: 'n1', coordinatorExclusion: '' })]), undefined);
    // All joined at one instant, so the tie goes by ID and 'bmc-host' sorts first.
    const targets = [at('n1'), at('bmc-host'), at('n2')];
    assert.equal(defaultCoordinator(targets, cands), 'n1');
    // Without the api's refusal the same targets default to the BMC host: the skip is what moves it.
    assert.equal(defaultCoordinator(targets, [cand({ nodeId: 'n1' }), cand({ nodeId: 'bmc-host' }), cand({ nodeId: 'n2' })]), 'bmc-host');
    // The BMC host alone: no default, so the owner must choose.
    assert.equal(defaultCoordinator([at('bmc-host')], [bmc]), '');
  });

  // TC-1233-56 (the decisions; the rendered toggle is in the component tests)
  test('archGroups counts pickable nodes per architecture the tile runs, and pickAll never takes a refused row', () => {
    const arm = Array.from({ length: 6 }, (_, i) => cand({ nodeId: `a${i}`, architecture: 'arm64' }));
    const amd = [cand({ nodeId: 'x1', architecture: 'amd64' }), cand({ nodeId: 'x2', architecture: 'amd64' })];
    const bmc = cand({ nodeId: 'bmc', architecture: 'arm64', excluded: "Node bmc is the cluster's BMC host, so it cannot also be one of its boards." });
    const noArch = cand({ nodeId: 'q', architecture: '', excluded: 'Node q has not reported its architecture.' });
    const fw = cand({ nodeId: 'fw', role: 'firewall', excluded: 'Node fw is a firewall node; a runner pool takes compute nodes only.' });
    const all = [...arm, ...amd, bmc, noArch, fw];
    assert.deepEqual(archGroups(all, 'both'), [
      { arch: 'amd64', pickable: 2 },
      { arch: 'arm64', pickable: 6 },
    ]);
    assert.equal(defaultArch(archGroups(all, 'both')), 'arm64');
    assert.deepEqual(archGroups(all, 'arm64'), [{ arch: 'arm64', pickable: 6 }]);
    const rows = rowsFor(all, 'arm64');
    // F-1233-99, TC-1233-54: a node with no architecture is not listed; a
    // member that lost it stays, ticked and clear-only.
    assert.deepEqual(rows.map((r) => r.nodeId), ['a0', 'a1', 'a2', 'a3', 'a4', 'a5', 'bmc']);
    assert.deepEqual(rowsFor([...all, { ...noArch, nodeId: 'm', member: true }], 'arm64').map((r) => r.nodeId), ['a0', 'a1', 'a2', 'a3', 'a4', 'a5', 'bmc', 'm']);
    assert.deepEqual(pickAll(rows), ['a0', 'a1', 'a2', 'a3', 'a4', 'a5']);
    assert.equal(defaultArch([]), '');
  });

  // TC-1233-57
  test('deployReady is true only when every input holds, with one reason otherwise', () => {
    const ok: DeployReadyInput = {
      missing: [],
      nodeCount: 2,
      maxMembers: 64,
      maxMembersSentence: 'A runner pool takes at most 64 nodes, so it runs at most 64 jobs at once. Pick 64 nodes or fewer.',
      coordinator: 'c',
      name: 'pool-x',
      github: { refused: false, discovered: true, inFlight: false, previewShown: true, previewRefused: false, needs: null },
    };
    assert.deepEqual(deployReady(ok), { ready: true });
    const g = (over: Partial<DeployReadyInput['github']>) => ({ ...ok, github: { ...ok.github, ...over } });
    const cases: [string, DeployReadyInput, RegExp][] = [
      ['no node', { ...ok, nodeCount: 0 }, /Pick at least one node/],
      ['over the maximum', { ...ok, nodeCount: 65 }, /at most 64 nodes/],
      ['no coordinator', { ...ok, coordinator: '' }, /coordinator/],
      ['an empty name', { ...ok, name: ' ' }, /Name the app/],
      ['an operation missing', { ...ok, missing: ['app.deploy'] }, /app\.deploy permission/],
      ['no discovery yet', g({ discovered: false, previewShown: false }), /Connect GitHub/],
      ['no preview yet', g({ previewShown: false }), /Reading what this selection/],
      // F-1233-95: nothing chosen is asked for, never "Reading…".
      ['no group chosen', g({ previewShown: false, needs: 'group' }), /^Choose the runner group/],
      ['no repository ticked', g({ previewShown: false, needs: 'repositories' }), /^Tick at least one repository/],
      ['no runs-on name', g({ previewShown: false, needs: 'name' }), /^Give the pool a runs-on name/],
      ['a preview in flight', g({ inFlight: true }), /Reading what this selection/],
      ['a PreviewRefusal', g({ previewRefused: true }), /cannot be deployed/],
      ['a discover refusal shown', g({ refused: true }), /GitHub refused/],
    ];
    const reasons = new Set<string>();
    for (const [label, input, want] of cases) {
      const r = deployReady(input);
      assert.equal(r.ready, false, label);
      if (!r.ready) {
        assert.match(r.reason, want, label);
        reasons.add(r.reason);
      }
    }
  });

  // F-1233-95: selectionNeed names what is still to choose, by scope.
  test('selectionNeed asks for the group, a repository or the name, and nothing once complete', () => {
    const org: Selection = { scope: 'organization', repositoryIds: [], privateRunnerGroupId: 0, publicRunnerGroupId: 0, scaleSetName: 'rasputin-arm64' };
    const repo: Selection = { ...org, scope: 'repository' };
    assert.equal(selectionNeed(null), null);
    assert.equal(selectionNeed(org), 'group');
    assert.equal(selectionNeed({ ...org, privateRunnerGroupId: 7 }), null);
    assert.equal(selectionNeed(repo), 'repositories');
    assert.equal(selectionNeed({ ...repo, repositoryIds: [3] }), null);
    assert.equal(selectionNeed({ ...repo, repositoryIds: [3], scaleSetName: ' ' }), 'name');
  });

  // TC-1233-59
  test('deployPlan returns exactly the steps left, from the api facts', () => {
    const input: DeployInput = { nodeIds: ['n1', 'n2'], arch: 'arm64', clientId: 'Iv23li1', installationId: 42, selection: SEL };
    const app = { id: 'A' };
    const f = (over: Partial<DeployFacts>): DeployFacts => ({ app, status: status(), pool: viewOf(), ...over });
    assert.deepEqual(deployPlan(input, { app: null, status: null, pool: null }), ['install', 'bind', 'members', 'limit', 'deploy']);
    assert.deepEqual(deployPlan(input, f({ status: { ...status(), bound: false, binding: undefined }, pool: null })), ['bind', 'members', 'limit', 'deploy']);
    assert.deepEqual(deployPlan(input, f({})), ['deploy'], 'bound alike, members equal, limit = N');
    assert.deepEqual(deployPlan(input, f({ status: status({ privateRunnerGroupId: 8 }) })), ['bind', 'deploy'], 'another selection');
    assert.deepEqual(deployPlan(input, f({ status: status({ clientId: 'other' }) })), ['bind', 'deploy'], 'another client');
    assert.deepEqual(deployPlan(input, f({ status: status({ installationId: 43 }) })), ['bind', 'deploy'], 'another installation');
    assert.deepEqual(deployPlan(input, f({ pool: null })), ['members', 'limit', 'deploy'], 'pool absent');
    assert.deepEqual(deployPlan(input, f({ pool: viewOf({ members: [{ nodeId: 'n1', hostname: '', architecture: 'arm64' }] }) })), ['members', 'deploy'], 'other members');
    assert.deepEqual(deployPlan({ ...input, nodeIds: ['n2', 'n1'] }, f({})), ['deploy'], 'members equal in any order');
    assert.deepEqual(deployPlan(input, f({ pool: viewOf({ maxRunning: 0 }) })), ['limit', 'deploy'], 'maxRunning ≠ N');
    assert.deepEqual(deployPlan({ ...input, selection: null }, f({})), ['deploy'], 'the pool page reuses the binding');
    const empty = viewOf({ members: [], maxRunning: 0 });
    assert.deepEqual(deployPlan({ ...input, nodeIds: [] }, f({ pool: empty })), ['members', 'limit', 'deploy'], 'no node ticked: nodes and limit are left');
    // F-1233-33: once deployed, nothing is left, whatever the state now.
    for (const over of [{}, { status: null }, { pool: viewOf({ maxRunning: 0 }) }, { pool: null }, { status: status({ privateRunnerGroupId: 8 }) }] as Partial<DeployFacts>[]) {
      assert.deepEqual(deployPlan(input, f({ ...over, app: { id: 'A', lastDeployed: '2027-01-01T00:00:00Z' } })), []);
    }
  });
});
