// The DOM must exist before react-dom loads: keep this import first.
import { button, click, render, settle, type, type Rendered } from '../../test/dom';
import { assertAbsent } from '../../test/dom-assert';
import assert from 'node:assert/strict';
import { afterEach, describe, test } from 'node:test';
import { ApiError } from '../../lib/api';
import { MeContext } from '../../lib/me-context';
import type { OperationName } from '../../lib/operations.gen';
import type { App, GitHubAppRequest, GitHubAppStatus, GitHubDiscovery, Job, RunnerPoolCandidates, RunnerPoolView } from '../../lib/types';
import { RunnerPoolLink } from './RunnerPoolLink';
import { RunnerPoolPage, type PoolPageApi } from './RunnerPoolPage';
import {
  APP,
  appOf,
  boundStatus,
  cand,
  copied,
  discoveryOf,
  domText,
  field,
  job,
  KEY,
  meWith,
  NEEDLE,
  NODES,
  OWNER_OPS,
  paste,
  previewOf,
  UNBOUND,
  viewOf,
} from './fixtures.test-util';

// The runner pool's page, /apps/runner-pool?id= (geekdojo/geekdojo-brain#1233),
// over an injected api and job runner holding the app's state.

const DEPLOYED = '2027-01-01T00:00:00Z';
const A_SENTENCE = "Node pi-02 is the cluster's BMC host, so it cannot also be one of its boards.";

interface State {
  app: App | null;
  status: GitHubAppStatus;
  view: RunnerPoolView;
  cands: RunnerPoolCandidates;
}

interface Logged {
  name: string;
  args: unknown[];
}

function state(over: Partial<State> = {}): State {
  return {
    app: appOf({ lastDeployed: DEPLOYED }),
    status: boundStatus(),
    view: viewOf(),
    cands: {
      poolArch: 'arm64',
      candidates: [
        cand('pi-01'),
        cand('pi-02', { member: true }),
        cand('pi-03', { member: true }),
        cand('pi-04'),
        cand('n100-a', { architecture: 'amd64', excluded: 'Node n100-a is an amd64 node; this pool runs arm64.' }),
      ],
    },
    ...over,
  };
}

interface Harness {
  s: State;
  log: Logged[];
  api: PoolPageApi;
  runJob: (kind: string, spec: unknown) => Promise<Job>;
  discover: (body: GitHubAppRequest) => Promise<GitHubDiscovery>;
  jobAnswer: (kind: string) => Job;
}

function harness(s: State): Harness {
  const log: Logged[] = [];
  const h: Harness = {
    s,
    log,
    api: undefined as never,
    runJob: undefined as never,
    discover: (b) => Promise.resolve(b.scope ? previewOf(b.privateRunnerGroupId ?? 0) : discoveryOf()),
    jobAnswer: () => job('succeeded'),
  };
  const rec =
    <A extends unknown[], R>(name: string, fn: (...a: A) => Promise<R>) =>
    (...a: A): Promise<R> => {
      log.push({ name, args: a });
      return fn(...a);
    };
  h.api = {
    listApps: rec('listApps', async () => (h.s.app ? [h.s.app] : [])),
    listNodes: rec('listNodes', async () => NODES),
    getRunnerPool: rec('pool', async () => h.s.view),
    getRunnerPoolCandidates: rec('candidates', async () => h.s.cands),
    getGitHubAppStatus: rec('status', async () => h.s.status),
    discoverGitHubApp: rec('discover', async (_id: string, b: GitHubAppRequest) => h.discover(b)),
    putGitHubApp: rec('put', async () => {
      h.s.status = boundStatus();
      return h.s.status.binding!;
    }),
    deleteGitHubApp: rec('delete', async () => {
      h.s.status = UNBOUND;
    }),
    deployApp: rec('deployApp', async () => job('queued')),
    awaitJob: rec('awaitJob', async () => {
      h.s.app = { ...h.s.app!, lastDeployed: DEPLOYED };
      return job('succeeded');
    }),
  };
  h.runJob = async (kind, spec) => {
    log.push({ name: kind, args: [spec] });
    const answer = h.jobAnswer(kind);
    if (answer.status !== 'succeeded') return answer;
    const sp = spec as { nodeIds?: string[]; maxRunning?: number };
    if (kind === 'runner_pool.set_members') h.s.view = { ...h.s.view, members: (sp.nodeIds ?? []).map((id) => ({ nodeId: id, hostname: id, architecture: 'arm64' })) };
    if (kind === 'runner_pool.set_limit') h.s.view = { ...h.s.view, maxRunning: sp.maxRunning ?? 0 };
    if (kind === 'runner_pool.set_network') h.s.view = { ...h.s.view, reach: (spec as { reach: RunnerPoolView['reach'] }).reach };
    return answer;
  };
  return h;
}

let mounted: Rendered | undefined;
afterEach(async () => {
  await mounted?.unmount();
  mounted = undefined;
  document.body.innerHTML = '';
});

async function open(h: Harness, ops: readonly OperationName[] = OWNER_OPS, id = APP): Promise<Rendered> {
  mounted = await render(
    <MeContext.Provider value={meWith(ops)}>
      <RunnerPoolPage appId={id} api={h.api} runJob={h.runJob} />
    </MeContext.Provider>,
  );
  await settle();
  return mounted;
}

const body = () => document.body;
/** The section under the heading `label`. */
function section(label: string): HTMLElement {
  const s = Array.from(body().querySelectorAll('section')).find((x) => x.firstElementChild?.textContent === label);
  if (!s) throw new Error(`no section ${label}`);
  return s as HTMLElement;
}
const box = (id: string) => body().querySelector(`[data-node="${id}"] input`) as HTMLInputElement;
const sent = (h: Harness, name: string) => h.log.filter((l) => l.name === name);
const writes = (h: Harness) => h.log.filter((l) => !['listApps', 'listNodes', 'pool', 'candidates', 'status', 'discover'].includes(l.name));

describe('RunnerPoolPage', () => {
  // TC-1233-70, TC-1233-37 (the page's half), TC-1233-54 (rows); TC-1233-41
  // (the page's half: a pool whose app has lastDeployed, as a previous
  // release's deployed pool does, shows no FINISH SETUP)
  test('a deployed pool shows its sections and no step list; Nodes SAVE sends the ticked IDs', async () => {
    const h = harness(state());
    await open(h);
    for (const label of ['NODES', 'JOB LIMIT', 'NETWORK', 'GITHUB', 'RUNS-ON']) assert.ok(section(label), label);
    assertAbsent(body().querySelector('[data-panel="steps"]'), 'a step list renders');
    assert.throws(() => button(body(), 'FINISH SETUP'));
    assert.equal(box('pi-02').checked, true);
    assert.equal(box('pi-01').checked, false);
    assert.equal(body().querySelector('[data-node="pi-02"] [data-runs]')?.textContent, 'grafana, uptime-kuma');
    assertAbsent(body().querySelector('[data-node="n100-a"]'), 'an amd64 node is listed on an arm64 pool');
    await click(box('pi-04'));
    await click(button(section('NODES'), 'SAVE'));
    assert.deepEqual(sent(h, 'runner_pool.set_members').map((l) => l.args[0]), [{ appId: APP, arch: 'arm64', nodeIds: ['pi-02', 'pi-03', 'pi-04'] }]);
    assert.match(section('NODES').textContent ?? '', /The nodes were saved\./);

    const runs = section('RUNS-ON');
    assert.match(runs.textContent ?? '', /API-EXACT/);
    assert.match(runs.textContent ?? '', /API-ARCH/);
    const yaml = runs.querySelector('[data-yaml="private"]')?.textContent ?? '';
    assert.match(yaml, /runs-on: rasputin-arm64/);
    assert.equal(await copied(field('Copy the runs-on example'), click), yaml);
  });

  // TC-1233-70: an unknown or missing id
  for (const [label, id, s] of [
    ['an unknown id', 'NOPE', state()],
    ['a missing id', '', state()],
  ] as const) {
    test(`${label} shows a sentence, not a blank page`, async () => {
      const h = harness(s);
      await open(h, OWNER_OPS, id);
      assert.match(body().textContent ?? '', /No runner pool app has that ID\. Open it from the Apps page\./);
      assert.equal(writes(h).length, 0);
    });
  }

  test('a failed read shows the api sentence', async () => {
    const h = harness(state());
    h.api.listApps = () => Promise.reject(new ApiError('x', 500, 'API-APPS-DOWN: the apps could not be read.'));
    await open(h);
    assert.match(body().textContent ?? '', /API-APPS-DOWN/);
  });

  // F-1233-94: a member that cannot take a job now keeps its row and shows
  // the api's notEligibleNow sentence in one line, verbatim.
  test('a held member shows the api\'s can\'t-take-a-job-now reason in one line and stays saveable', async () => {
    const HELD = 'Node pi-02 is not eligible now: it is being updated.';
    const s = state();
    s.cands.candidates![1] = cand('pi-02', { member: true, notEligibleNow: HELD });
    const h = harness(s);
    await open(h);
    const row = body().querySelector('[data-node="pi-02"]')!;
    assert.equal(row.querySelector('[data-not-now]')?.textContent, HELD);
    assert.equal(row.querySelectorAll('[data-not-now]').length, 1);
    // What else runs is still shown, and the member is not refused.
    assert.equal(row.querySelector('[data-runs]')?.textContent, 'grafana, uptime-kuma');
    assert.equal(box('pi-02').checked, true);
    assert.equal(box('pi-02').disabled, false);
    assert.equal(body().querySelectorAll('[data-not-now]').length, 1, 'a free member shows a reason');
    assert.equal(button(section('NODES'), 'SAVE').disabled, false);
  });

  // TC-1233-47 (c)
  test('a member that became the BMC host is clear-only and blocks SAVE until cleared', async () => {
    const s = state();
    s.cands.candidates![1] = cand('pi-02', { member: true, excluded: A_SENTENCE });
    const h = harness(s);
    await open(h);
    const a = box('pi-02');
    assert.equal(a.checked, true);
    assert.equal(a.disabled, false);
    assert.equal(body().querySelector('[data-node="pi-02"] [data-runs]')?.textContent, A_SENTENCE);
    const save = button(section('NODES'), 'SAVE');
    assert.equal(save.disabled, true);
    assert.match(section('NODES').textContent ?? '', new RegExp(`Clear pi-02 to save: ${A_SENTENCE.replace(/[.']/g, '.')}`));
    await click(a);
    assert.equal(box('pi-02').checked, false);
    assert.equal(box('pi-02').disabled, true, 'a cleared refused member can be ticked again');
    await click(box('pi-04'));
    await click(button(section('NODES'), 'SAVE'));
    assert.deepEqual((sent(h, 'runner_pool.set_members')[0].args[0] as { nodeIds: string[] }).nodeIds, ['pi-03', 'pi-04']);
    assert.match(section('NODES').textContent ?? '', /The nodes were saved\./);
  });

  // TC-1233-28 (the page), TC-1233-36
  test('the limit SAVE and PAUSE are one click each, and a paused deployed pool shows no FINISH SETUP', async () => {
    const h = harness(state());
    await open(h);
    const lim = section('JOB LIMIT');
    assert.match(lim.textContent ?? '', /No worker runs while no job is waiting\./);
    const input = field<HTMLInputElement>('Jobs at once');
    for (const bad of ['0', '65', 'abc']) {
      await type(input, bad);
      assert.equal(button(section('JOB LIMIT'), 'SAVE').disabled, true, bad);
      assert.match(section('JOB LIMIT').textContent ?? '', /\./);
    }
    await type(input, '3');
    await click(button(section('JOB LIMIT'), 'SAVE'));
    await click(button(section('JOB LIMIT'), 'PAUSE'));
    assert.deepEqual(sent(h, 'runner_pool.set_limit').map((l) => (l.args[0] as { maxRunning: number }).maxRunning), [3, 0]);
    assert.equal(body().querySelectorAll('[role="dialog"]').length, 0, 'a dialog opened');
    assert.match(section('JOB LIMIT').textContent ?? '', /Paused: no job runs\./);
    assertAbsent(body().querySelector('[data-panel="finish-setup"]'), 'FINISH SETUP after PAUSE');
    assertAbsent(body().querySelector('[data-panel="steps"]'), 'a step list after PAUSE');
    assert.equal(sent(h, 'runner_pool.set_limit').length, 2, 'a request set the limit back');
  });

  // TC-1233-35 (the rendered half)
  test('the network switches show their text inline and Home saves in one SAVE with its acknowledgement', async () => {
    const h = harness(state());
    await open(h);
    const net = () => section('NETWORK');
    for (const l of ['HOME NETWORK off', 'MESH off', 'CONSOLE off']) assert.ok(field(l), l);
    assert.equal(field<HTMLInputElement>('Egress github').checked, true);
    assert.match(net().textContent ?? '', /RECOMMENDED/);
    for (const s of ['API-EGRESS-GITHUB', 'API-EGRESS-REGISTRIES', 'API-EGRESS-OPEN']) assert.match(net().textContent ?? '', new RegExp(s));
    assert.doesNotMatch(net().textContent ?? '', /API-OPENS-HOME/);
    await click(field('HOME NETWORK off'));
    for (const s of ['API-OPENS-HOME', 'API-DNS-HOME', 'API-HOME-1']) assert.match(net().textContent ?? '', new RegExp(s));
    assertAbsent(net().querySelector('input[type="checkbox"]'), 'an acknowledgement checkbox');
    await click(button(net(), 'SAVE — TURN ON HOME NETWORK'));
    const spec = sent(h, 'runner_pool.set_network')[0].args[0] as { acknowledgeHomeNetworkWarnings: boolean; reach: { home: boolean } };
    assert.equal(spec.acknowledgeHomeNetworkWarnings, true);
    assert.equal(spec.reach.home, true);
    assert.equal(body().querySelectorAll('[role="dialog"]').length, 0);
    h.jobAnswer = () => job('failed', 'API-NET-FAILED: the network settings were not changed.');
    await click(field('MESH off'));
    await click(button(net(), 'SAVE — TURN ON MESH'));
    assert.match(net().textContent ?? '', /API-NET-FAILED/);
  });

  // TC-1233-34
  test('a widened group is shown by name with NEW before one keyless CONFIRM', async () => {
    const s = state({ status: boundStatus({ check: { ok: false, code: 'github_scope_refused', reason: 'group_widened', message: 'API-WIDENED: the group now holds more repositories.' } }) });
    const h = harness(s);
    h.discover = async () =>
      discoveryOf({
        preview: {
          scope: {},
          members: [
            { id: 1, fullName: 'hollow-pine-labs/api', private: true, confirmed: true },
            { id: 2, fullName: 'hollow-pine-labs/new-repo', private: true, confirmed: false },
          ],
          publicRepositories: 0,
        },
      });
    await open(h);
    const d = sent(h, 'discover');
    assert.equal(d.length, 1, 'with no click, one discover');
    assert.deepEqual(d[0].args, [APP, { clientId: 'Iv23liQ7', installationId: 4242, scope: 'organization', scaleSetName: 'rasputin-arm64', privateRunnerGroupId: 7 }]);
    const gh = section('GITHUB');
    assert.match(gh.textContent ?? '', /API-WIDENED/);
    const items = Array.from(gh.querySelectorAll('[data-panel="drift"] li')).map((li) => li.textContent);
    assert.deepEqual(items, ['hollow-pine-labs/api ', 'hollow-pine-labs/new-repo NEW']);
    await click(button(gh, 'CONFIRM CURRENT MEMBERS'));
    const puts = sent(h, 'put');
    assert.equal(puts.length, 1);
    assert.equal('privateKey' in (puts[0].args[1] as object), false);
    assert.equal((puts[0].args[1] as GitHubAppRequest).acknowledgeResidualPrivilege, true);
    assert.equal(body().querySelectorAll('[role="dialog"]').length, 0);
    assertAbsent(body().querySelector('[data-panel="finish-setup"]'), 'FINISH SETUP renders');
  });

  // TC-1233-34: before the list, on a failure or a refusal, no CONFIRM.
  for (const [label, answer, s] of [
    ['503', () => Promise.reject(new ApiError('x', 503, 'API-GITHUB-UNAVAILABLE: GitHub did not answer.')), /API-GITHUB-UNAVAILABLE/],
    ['a PreviewRefusal', () => Promise.resolve(discoveryOf({ previewRefusal: { reason: 'group_public', message: 'API-PREVIEW-REFUSED: public.' } })), /API-PREVIEW-REFUSED/],
  ] as const) {
    test(`a drift discover answering ${label} shows the sentence and no CONFIRM`, async () => {
      const st = state({ status: boundStatus({ check: { ok: false, code: 'github_scope_refused', reason: 'group_widened', message: 'w' } }) });
      const h = harness(st);
      let release!: () => void;
      const gate = new Promise<void>((r) => (release = r));
      h.discover = async () => {
        await gate;
        return answer();
      };
      await open(h);
      assert.throws(() => button(body(), 'CONFIRM CURRENT MEMBERS'), 'CONFIRM before the list');
      release();
      await settle();
      assert.match(section('GITHUB').textContent ?? '', s);
      assert.throws(() => button(body(), 'CONFIRM CURRENT MEMBERS'));
      assert.equal(sent(h, 'discover').length, 1, 'a second discover with no new Status');
    });
  }

  // TC-1233-49
  test('DISCONNECT opens one confirmation; cancel sends nothing and DISCONNECT sends one DELETE', async () => {
    const h = harness(state());
    await open(h);
    await click(button(section('GITHUB'), 'DISCONNECT'));
    const dialog = body().querySelector('[role="dialog"]') as HTMLElement;
    assert.match(dialog.textContent ?? '', /deletes the stored key, so without its \.pem file you must generate a new key on GitHub/);
    assertAbsent(dialog.querySelector('input'), 'a checkbox or typed confirmation');
    assert.equal(Array.from(dialog.querySelectorAll('button')).filter((b) => b.textContent === 'DISCONNECT').length, 1);
    await click(button(dialog, 'CANCEL'));
    assert.equal(sent(h, 'delete').length, 0);
    await click(button(section('GITHUB'), 'DISCONNECT'));
    await click(button(body().querySelector('[role="dialog"]')!, 'DISCONNECT'));
    assert.equal(sent(h, 'delete').length, 1);
    assert.ok(field('Client ID'), 'the connect form');
    assert.ok(field('Private key'));
    assertAbsent(body().querySelector('[aria-label="Installation ID"]'), 'an installation ID field');
    assertAbsent(body().querySelector('[data-panel="finish-setup"]'), 'FINISH SETUP after DISCONNECT');
  });

  // TC-1233-31 (the page)
  test('each section offers its controls only with its operation', async () => {
    const h = harness(state());
    await open(h, ['apps.read', 'nodes.read']);
    for (const name of ['SAVE', 'PAUSE', 'SAVE — TURN ON HOME NETWORK', 'DISCONNECT', 'CHANGE GITHUB SETTINGS', 'CONFIRM CURRENT MEMBERS']) assert.throws(() => button(body(), name), name);
    await mounted!.unmount();
    mounted = undefined;
    const per: [OperationName, string, string][] = [
      ['runner_pool.set_members', 'NODES', 'SAVE'],
      ['runner_pool.set_limit', 'JOB LIMIT', 'PAUSE'],
      ['runner_pool.set_network', 'NETWORK', 'SAVE'],
      ['app.set_secret', 'GITHUB', 'DISCONNECT'],
    ];
    for (const [op, label, name] of per) {
      await open(harness(state()), OWNER_OPS.filter((o) => o !== op));
      assert.throws(() => button(section(label), name), op);
      for (const [other, l2, n2] of per) if (other !== op) assert.ok(button(section(l2), n2), `${other} with ${op} missing`);
      await mounted!.unmount();
      mounted = undefined;
    }
  });

  // TC-1233-61
  for (const [after, s, want] of [
    ['step 1 (unbound)', state({ app: appOf(), status: UNBOUND, view: viewOf({ poolId: undefined, members: [], maxRunning: 0 }) }), ['bind', 'members', 'limit', 'deploy']],
    ['step 2', state({ app: appOf(), view: viewOf({ members: [], maxRunning: 0 }) }), ['members', 'limit', 'deploy']],
    ['step 3', state({ app: appOf(), view: viewOf({ maxRunning: 0 }) }), ['limit', 'deploy']],
    ['step 4', state({ app: appOf() }), ['deploy']],
  ] as const) {
    test(`after ${after} the page shows the steps left and FINISH SETUP runs only those`, async () => {
      const h = harness(s);
      await open(h);
      const panel = () => body().querySelector('[data-panel="finish-setup"]') as HTMLElement;
      assert.ok(panel(), 'no FINISH SETUP panel');
      const states = Array.from(panel().querySelectorAll('[data-step]')).map((e) => [e.getAttribute('data-step'), e.getAttribute('data-state')]);
      const all = ['install', 'bind', 'members', 'limit', 'deploy'];
      assert.deepEqual(states, all.map((st) => [st, (want as readonly string[]).includes(st) ? 'waiting' : 'done']));
      const unbound = after.startsWith('step 1');
      if (unbound) {
        assert.ok(field('Private key'), 'the key is asked for while unbound');
        // After step 1 the owner ticks nodes on the page.
        assert.equal(box('pi-02').checked, false);
        for (const id of ['pi-01', 'pi-02', 'pi-04']) await click(box(id));
        await paste(field('Client ID'), 'Iv23liQ7');
        await paste(field('Private key'), KEY);
        assert.ok(!domText().includes(NEEDLE));
      } else {
        assertAbsent(body().querySelector('[aria-label="Private key"]'), 'the key is asked for while bound');
        // No member set yet (after step 2): the owner ticks the nodes here too.
        if (!s.view.members?.length) for (const id of ['pi-02', 'pi-03']) await click(box(id));
      }
      const n = unbound ? 3 : 2;
      await click(button(body(), 'FINISH SETUP'));
      const ran = writes(h).map((l) => l.name);
      const map: Record<string, string[]> = { bind: ['put'], members: ['runner_pool.set_members'], limit: ['runner_pool.set_limit'], deploy: ['deployApp', 'awaitJob'] };
      assert.deepEqual(ran, (want as readonly string[]).flatMap((st) => map[st]));
      const lim = sent(h, 'runner_pool.set_limit');
      if (lim.length) assert.equal((lim[0].args[0] as { maxRunning: number }).maxRunning, n);
      if (unbound) assert.equal((sent(h, 'put')[0].args[1] as GitHubAppRequest).privateKey, KEY);
      // Done: the page reloads as a deployed pool.
      assertAbsent(body().querySelector('[data-panel="finish-setup"]'), 'FINISH SETUP after it finished');
      assert.ok(section('JOB LIMIT'));
    });
  }

  // TC-1233-61: a deployed pool that is paused, changed or disconnected is never unfinished.
  for (const [label, s] of [
    ['paused', state({ view: viewOf({ maxRunning: 0 }) })],
    ['changed in members', state({ view: viewOf({ members: [{ nodeId: 'pi-01', hostname: 'pi-01', architecture: 'arm64' }] }) })],
    ['disconnected', state({ status: UNBOUND })],
  ] as const) {
    test(`a deployed pool that is ${label} shows no FINISH SETUP`, async () => {
      const h = harness(s);
      await open(h);
      assertAbsent(body().querySelector('[data-panel="finish-setup"]'), 'FINISH SETUP renders');
      assertAbsent(body().querySelector('[data-panel="steps"]'), 'a step list renders');
      assert.equal(writes(h).length, 0);
    });
  }
});

// TC-1233-38
describe('RunnerPoolLink', () => {
  for (const [label, read, shown] of [
    ['a pool', async () => viewOf(), true],
    ['a grant and no pool', async () => viewOf({ poolId: undefined }), true],
    ['neither (an ordinary app)', async () => viewOf({ poolId: undefined, grant: { granted: false } }), false],
    ['a failed read', async () => Promise.reject(new ApiError('x', 404, 'no')), false],
  ] as const) {
    test(`${label}: ${shown ? 'the link' : 'no link'}`, async () => {
      mounted = await render(<RunnerPoolLink appId={APP} appName="ci" read={read as () => Promise<RunnerPoolView>} />);
      await settle();
      const a = body().querySelector('a[aria-label="Runner pool page for ci"]');
      if (shown) assert.equal(a?.getAttribute('href'), `/apps/runner-pool?id=${APP}`);
      else assertAbsent(a, 'a link for an app with no grant or pool');
    });
  }
});
