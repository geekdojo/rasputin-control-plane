// The DOM must exist before react-dom loads: keep this import first.
import { button, click, render, settle, type, type Rendered } from '../../test/dom';
import { assertAbsent } from '../../test/dom-assert';
import assert from 'node:assert/strict';
import { afterEach, describe, test } from 'node:test';
import { ApiError } from '../../lib/api';
import type { OperationName } from '../../lib/operations.gen';
import { MeContext } from '../../lib/me-context';
import type { App, CatalogTile, GitHubAppRequest, GitHubAppStatus, GitHubDiscovery, Job, Node, RunnerPoolNewCandidates } from '../../lib/types';
import { DeployDrawer, RUNNER_POOL_GUIDE_HREF, type DrawerApi } from './DeployDrawer';
import {
  APP,
  BMC_COORDINATOR_SENTENCE,
  BMC_SENTENCE,
  boundStatus,
  CANDIDATES,
  copied,
  discoveryOf,
  domText,
  drop,
  field,
  held,
  job,
  KEY,
  meWith,
  NEEDLE,
  NODES,
  OFF,
  OWNER_OPS,
  paste,
  previewOf,
  STATEMENTS,
  blur,
  choose,
  appOf,
  viewOf,
} from './fixtures.test-util';

// The deploy drawer (geekdojo/geekdojo-brain#1233), rendered with an injected
// api and job runner, so every answer and its order is the test's.

const TILE: CatalogTile = {
  id: 'github-runner-pool',
  name: 'GitHub Actions runner pool',
  tagline: 'Run your GitHub Actions jobs on your own nodes.',
  collection: 'essentials',
  arch: 'both',
  ramFloorMB: 256,
  exposureDefault: 'lan-only',
  ports: [],
  requires: ['tile.runner-pool'],
};

const TARGETS: Node[] = NODES.filter((n) => n.role === 'compute' && n.status !== 'offline');

interface Logged {
  name: string;
  args: unknown[];
}

interface Harness {
  api: DrawerApi;
  log: Logged[];
  discovers: GitHubAppRequest[];
  runJob: (kind: string, spec: unknown, signal?: AbortSignal) => Promise<Job>;
  /** The next discover answers, in order; the default answers discoverOf or previewOf. */
  next: (Promise<GitHubDiscovery> | (() => Promise<GitHubDiscovery>))[];
  fail: Partial<Record<string, () => Promise<never> | Promise<Job>>>;
}

function harness(over: Partial<DrawerApi> = {}, cands: Partial<RunnerPoolNewCandidates> = {}): Harness {
  const log: Logged[] = [];
  const discovers: GitHubAppRequest[] = [];
  const h: Harness = { api: undefined as never, log, discovers, runJob: undefined as never, next: [], fail: {} };
  const rec =
    <A extends unknown[], R>(name: string, fn: (...a: A) => Promise<R>) =>
    (...a: A): Promise<R> => {
      log.push({ name, args: a });
      const f = h.fail[name];
      if (f) return f() as Promise<R>;
      return fn(...a);
    };
  let status: GitHubAppStatus = { bound: false, runsOn: {}, statements: discoveryOf().statements, publicRepositoriesEnabled: false };
  // The api's state as the calls leave it, so a RETRY reads what a real api would answer.
  const apps: App[] = [];
  let pool = viewOf({ members: [], maxRunning: 0 });
  h.api = {
    getNewPoolCandidates: rec('getNewPoolCandidates', async () => ({
      candidates: CANDIDATES,
      reach: OFF,
      egressModes: [],
      maxMembers: 64,
      maxMembersSentence: 'API-MAX: a runner pool takes at most 64 nodes. Pick 64 nodes or fewer.',
      statements: STATEMENTS,
      ...cands,
    })),
    listApps: rec('listApps', async () => [...apps]),
    discoverGitHubAppForTile: (tileId: string, body: GitHubAppRequest) => {
      log.push({ name: 'discover', args: [tileId, body] });
      discovers.push(body);
      const n = h.next.shift();
      if (n) return typeof n === 'function' ? n() : n;
      return Promise.resolve(body.scope ? previewOf(body.privateRunnerGroupId ?? 0) : discoveryOf());
    },
    installCatalogApp: rec('install', async () => {
      const app = appOf();
      apps.push(app);
      return app;
    }),
    putGitHubApp: rec('put', async () => {
      status = boundStatus();
      return status.binding!;
    }),
    getGitHubAppStatus: rec('status', async () => status),
    getRunnerPool: rec('pool', async () => pool),
    deployApp: rec('deployApp', async () => job('queued')),
    awaitJob: rec('awaitJob', async () => job('succeeded')),
    ...over,
  };
  h.runJob = (kind, spec) => {
    log.push({ name: kind, args: [spec] });
    const f = h.fail[kind];
    if (f) return f() as Promise<Job>;
    const sp = spec as { nodeIds?: string[]; maxRunning?: number };
    if (kind === 'runner_pool.set_members') pool = { ...pool, members: (sp.nodeIds ?? []).map((id) => ({ nodeId: id, hostname: id, architecture: 'arm64' })) };
    if (kind === 'runner_pool.set_limit') pool = { ...pool, maxRunning: sp.maxRunning ?? 0 };
    return Promise.resolve(job('succeeded'));
  };
  return h;
}

let mounted: Rendered | undefined;
afterEach(async () => {
  await mounted?.unmount();
  mounted = undefined;
  document.body.innerHTML = '';
});

async function open(h: Harness, ops: readonly OperationName[] = OWNER_OPS, nodes: Node[] = NODES): Promise<Rendered> {
  mounted = await render(
    <MeContext.Provider value={meWith(ops)}>
      <DeployDrawer tile={TILE} nodes={nodes} deployTargets={TARGETS} onClose={() => undefined} api={h.api} runJob={h.runJob} />
    </MeContext.Provider>,
  );
  return mounted;
}

const body = () => document.body;
const rowOf = (id: string) => body().querySelector(`[data-node="${id}"]`) as HTMLElement;
const box = (id: string) => rowOf(id).querySelector('input') as HTMLInputElement;
const deployBtn = () => button(body(), 'DEPLOY');
const names = (h: Harness) => h.log.map((l) => l.name).filter((n) => !['getNewPoolCandidates', 'listApps'].includes(n));

/** Pastes the client ID and the key, the two pastes of the mockup's five clicks. */
async function connect(): Promise<void> {
  await paste(field('Client ID'), 'Iv23liQ7');
  await paste(field('Private key'), KEY);
}

/** Ticks pi-02..pi-05 as in the mockup's state (b). */
async function tickFour(): Promise<void> {
  for (const id of ['pi-02', 'pi-03', 'pi-04', 'pi-05']) await click(box(id));
}

describe('DeployDrawer', () => {
  // TC-1233-54, TC-1233-56, TC-1233-65
  test('rows show only what else runs; the BMC host is shown and cannot be picked, and an unreported node is not listed', async () => {
    const h = harness();
    await open(h);
    const text = domText();
    // Only what else runs, no version, scratch or memory text.
    for (const word of ['2027.1.1', 'FREE', 'MEMORY', 'GiB', 'MiB', 'scratch']) assert.ok(!text.includes(word), word);
    assert.equal(rowOf('pi-01').querySelector('[data-runs]')?.textContent, 'nothing else');
    assert.equal(rowOf('pi-02').querySelector('[data-runs]')?.textContent, 'grafana, uptime-kuma');
    assert.equal(rowOf('pi-04').querySelector('[data-runs]')?.textContent, 'home-assistant');
    assert.match(rowOf('pi-05').textContent ?? '', /OFFLINE/);
    // The BMC host: shown, the api's sentence, unpickable.
    assert.equal(rowOf('pi-bmc').querySelector('[data-runs]')?.textContent, BMC_SENTENCE);
    assert.equal(box('pi-bmc').disabled, true);
    // F-1233-99, TC-1233-54: a node with no architecture is not rendered.
    assertAbsent(rowOf('pi-new'), 'the node with no architecture is listed');
    assert.ok(!text.includes('has not reported its architecture'), 'the no-architecture sentence is shown');
    // Non-compute nodes are not rendered; amd64 nodes are behind the toggle.
    assertAbsent(rowOf('fw'), 'the firewall is listed');
    assertAbsent(rowOf('n100-a'), 'an amd64 node is listed under arm64');
    // A node running apps, the coordinator's node and an offline node are pickable.
    for (const id of ['pi-02', 'pi-03', 'pi-05']) assert.equal(box(id).disabled, false, id);

    // TC-1233-65: the coordinator picker, its default and its one line.
    const coord = field<HTMLSelectElement>('Coordinator node');
    assert.deepEqual(Array.from(coord.options).map((o) => o.value), TARGETS.map((n) => n.id));
    assert.equal(coord.value, 'pi-01');
    // The BMC host is listed but cannot take the coordinator, with the api's
    // sentence (Bryce, 2027-01-01); every other target can.
    for (const o of Array.from(coord.options)) assert.equal(o.disabled, o.value === 'pi-bmc', o.value);
    assert.equal(body().querySelector('[data-coordinator-refused="pi-bmc"]')?.textContent, BMC_COORDINATOR_SENTENCE);
    assert.equal(body().querySelectorAll('[data-coordinator-refused]').length, 1);
    assert.match(rowOf('pi-01').textContent ?? '', /COORDINATOR/);
    assert.match(text, /For higher security, give the coordinator a node of its own\./);
    const guide = Array.from(body().querySelectorAll('a')).find((a) => a.textContent?.startsWith('Guide'));
    assert.equal(guide?.getAttribute('href'), RUNNER_POOL_GUIDE_HREF);
    await click(box('pi-03'));
    await choose(coord, 'pi-03');
    assert.match(rowOf('pi-03').textContent ?? '', /COORDINATOR/);
    assert.doesNotMatch(rowOf('pi-01').textContent ?? '', /COORDINATOR/);
    assert.equal(box('pi-03').checked, true, 'moving the coordinator leaves the tick');

    // TC-1233-56: the toggle, ALL, and switching clears the ticks.
    assert.ok(button(body(), 'ARM64 · 6'));
    assert.ok(button(body(), 'AMD64 · 2'));
    await click(field('ALL ARM64'));
    for (const id of ['pi-01', 'pi-02', 'pi-03', 'pi-04', 'pi-05', 'pi-06']) assert.equal(box(id).checked, true, id);
    assert.equal(box('pi-bmc').checked, false);
    assert.match(body().textContent ?? '', /6 nodes, so up to 6 jobs at once\./);
    await click(button(body(), 'AMD64 · 2'));
    assert.equal(box('n100-a').checked, false);
    assert.ok(field('ALL AMD64'));
    assert.match(body().textContent ?? '', /0 nodes, so up to 0 jobs at once\./);
    assert.equal(rowOf('n100-a').querySelector('[data-runs]')?.textContent, 'frigate');
    // Nothing here sent a discover.
    assert.equal(h.discovers.length, 0);
  });

  // The coordinator default never lands on the BMC host (Bryce, 2027-01-01),
  // even when it is the node the catalog's own default would pick.
  test('the coordinator defaults past the BMC host even when it joined first', async () => {
    const h = harness();
    const nodes = NODES.map((n) => (n.id === 'pi-bmc' ? { ...n, firstSeen: '2026-10-01T00:00:00Z' } : n));
    const targets = nodes.filter((n) => n.role === 'compute' && n.status !== 'offline');
    mounted = await render(
      <MeContext.Provider value={meWith(OWNER_OPS)}>
        <DeployDrawer tile={TILE} nodes={nodes} deployTargets={targets} onClose={() => undefined} api={h.api} runJob={h.runJob} />
      </MeContext.Provider>,
    );
    const coord = field<HTMLSelectElement>('Coordinator node');
    assert.equal(coord.value, 'pi-01');
    assert.doesNotMatch(rowOf('pi-bmc').textContent ?? '', /COORDINATOR/);
  });

  // TC-1233-56: an arm64 tile offers no AMD64 segment (F-1233-37).
  test('an arm64 tile offers no amd64 group and no toggle', async () => {
    const h = harness();
    mounted = await render(
      <MeContext.Provider value={meWith(OWNER_OPS)}>
        <DeployDrawer tile={{ ...TILE, arch: 'arm64' }} nodes={NODES} deployTargets={TARGETS} onClose={() => undefined} api={h.api} runJob={h.runJob} />
      </MeContext.Provider>,
    );
    assert.throws(() => button(body(), 'AMD64 · 2'));
    assert.throws(() => button(body(), 'ARM64 · 6'), 'one architecture renders no toggle');
    assert.ok(field('ALL ARM64'));
  });

  // Epic note: more than 64 nodes ticked shows the api's sentence and holds DEPLOY.
  test('ticking more nodes than the api allows shows its sentence and disables DEPLOY', async () => {
    const h = harness({}, { maxMembers: 2, maxMembersSentence: 'API-MAX: a runner pool takes at most 2 nodes.' });
    await open(h);
    await tickFour();
    assert.match(body().textContent ?? '', /API-MAX: a runner pool takes at most 2 nodes\./);
    assert.equal(deployBtn().disabled, true);
  });

  // TC-1233-55: running [] is "nothing else"; an absent list or an unread node is unknown.
  test('an empty running list reads nothing else, and an absent one or a failed node read says it is not known', async () => {
    const h = harness();
    await open(h, OWNER_OPS, NODES.map((n) => (n.id === 'pi-03' ? { ...n, running: [] } : { ...n, running: undefined })));
    assert.equal(rowOf('pi-03').querySelector('[data-runs]')?.textContent, 'nothing else');
    assert.equal(rowOf('pi-01').querySelector('[data-runs]')?.textContent, 'what else runs here is not known');
    await mounted!.unmount();
    mounted = undefined;
    await open(harness(), OWNER_OPS, []);
    assert.equal(rowOf('pi-01').querySelector('[data-runs]')?.textContent, 'what else runs here is not known');
  });

  // TC-1233-50, TC-1233-32
  test('discovers once both fields are filled, previews the lone group by itself, and never per keystroke', async () => {
    const h = harness();
    await open(h);
    await type(field<HTMLInputElement>('Client ID'), 'Iv23liQ7');
    assert.equal(h.discovers.length, 0, 'a keystroke sends nothing');
    await blur(field('Client ID'));
    assert.equal(h.discovers.length, 0, 'no key yet');
    await paste(field('Private key'), KEY);
    // One discover with no selection, then one preview of the lone fitting group.
    assert.equal(h.discovers.length, 2);
    assert.deepEqual(h.discovers[0], { clientId: 'Iv23liQ7', privateKey: KEY });
    assert.deepEqual(h.discovers[1], { clientId: 'Iv23liQ7', privateKey: KEY, scope: 'organization', scaleSetName: 'rasputin-arm64', privateRunnerGroupId: 7 });
    // The key is in no DOM node or attribute; the field says only that it was received.
    assert.ok(!domText().includes(NEEDLE), 'the key is in the DOM');
    const keyField = field<HTMLTextAreaElement>('Private key');
    assert.equal(keyField.value, '');
    assert.equal(keyField.getAttribute('placeholder'), 'PRIVATE KEY RECEIVED — NOT SHOWN');
    assert.equal(keyField.getAttribute('autocomplete'), 'off');
    assert.equal(keyField.getAttribute('spellcheck'), 'false');

    // None of these sends a discover.
    const name = field<HTMLInputElement>('Runs-on name');
    await type(name, 'rasputin-arm64x');
    await type(name, 'rasputin-arm64');
    await blur(name);
    await choose(field<HTMLSelectElement>('Private runner group'), '7');
    await click(box('pi-02'));
    await choose(field<HTMLSelectElement>('Coordinator node'), 'pi-02');
    assert.equal(h.discovers.length, 2, 'an unchanged name, the same group, nodes or the coordinator sent a discover');

    // Each of these sends exactly one.
    await type(name, 'ci-arm');
    await blur(name);
    assert.equal(h.discovers.length, 3);
    assert.equal(h.discovers[2].scaleSetName, 'ci-arm');
    await choose(field<HTMLSelectElement>('Private runner group'), '0');
    assert.equal(h.discovers.length, 3, 'an incomplete selection sends nothing');
  });

  // TC-1233-50: the name follows the architecture until edited; at most one in flight.
  test('changing the architecture re-previews an unedited name, and a held discover holds the next', async () => {
    const h = harness();
    await open(h);
    await connect();
    assert.equal(h.discovers.length, 2);
    await click(button(body(), 'AMD64 · 2'));
    assert.equal(h.discovers.length, 3);
    assert.equal(h.discovers[2].scaleSetName, 'rasputin-amd64');

    const first = held<GitHubDiscovery>();
    h.next.push(first.promise);
    const name = field<HTMLInputElement>('Runs-on name');
    await type(name, 'one');
    await blur(name);
    assert.equal(h.discovers.length, 4);
    await type(name, 'two');
    await blur(name);
    assert.equal(h.discovers.length, 4, 'a second discover went out while one was in flight');
    first.resolve(previewOf(7));
    await settle();
    assert.equal(h.discovers.length, 5);
    assert.equal(h.discovers[4].scaleSetName, 'two');
  });

  // TC-1233-50, F-1233-97, F-1233-95: repository scope (a personal account).
  test('in repository scope each change of the ticked repositories sends one discover, and none ticked sends none', async () => {
    const personal = discoveryOf({
      account: { id: 2, login: 'bryce', type: 'User' },
      scope: 'repository',
      found: 'personal_account',
      foundSentence: 'API-FOUND: a personal account.',
      runnerGroups: null,
      repositories: [
        { id: 31, fullName: 'bryce/api', private: true },
        { id: 32, fullName: 'bryce/web', private: true },
      ],
    });
    const h = harness();
    h.next.push(Promise.resolve(personal));
    await open(h);
    await tickFour();
    await connect();
    // None ticked: no preview goes out, and DEPLOY says to tick one.
    assert.equal(h.discovers.length, 1);
    assert.equal(field<HTMLInputElement>('Use bryce/api').checked, false);
    assert.equal(deployBtn().disabled, true);
    assert.match(body().textContent ?? '', /Tick at least one repository for the pool to run for\./);
    assert.doesNotMatch(body().textContent ?? '', /Reading what this selection/);

    await click(field('Use bryce/api'));
    assert.equal(h.discovers.length, 2);
    assert.deepEqual(h.discovers[1], { clientId: 'Iv23liQ7', privateKey: KEY, scope: 'repository', scaleSetName: 'rasputin-arm64', repositoryIds: [31] });
    assert.equal(deployBtn().disabled, false);
    await click(field('Use bryce/web'));
    assert.equal(h.discovers.length, 3);
    assert.deepEqual(h.discovers[2].repositoryIds, [31, 32]);
    await click(field('Use bryce/api'));
    assert.equal(h.discovers.length, 4);
    assert.deepEqual(h.discovers[3].repositoryIds, [32]);

    // Back to none: nothing is sent, and DEPLOY says why.
    await click(field('Use bryce/web'));
    assert.equal(h.discovers.length, 4, 'none ticked sent a discover');
    assert.equal(deployBtn().disabled, true);
    assert.match(body().textContent ?? '', /Tick at least one repository for the pool to run for\./);
  });

  // TC-1233-32: a dropped .pem file, and a remount forgets the key.
  test('a dropped key file is received the same way, and a remounted drawer holds no key', async () => {
    const h = harness();
    await open(h);
    await paste(field('Client ID'), 'Iv23liQ7');
    await drop(field('Private key'), KEY);
    assert.equal(h.discovers[0].privateKey, KEY);
    assert.ok(!domText().includes(NEEDLE));
    await mounted!.unmount();
    const h2 = harness();
    await open(h2);
    await paste(field('Client ID'), 'Iv23liQ7');
    assert.equal(h2.discovers.length, 0, 'no key after a remount');
    await tickFour();
    assert.equal(deployBtn().disabled, true);
  });

  // TC-1233-33, TC-1233-58, TC-1233-57; TC-1233-07 (the drawer's half: the
  // api's foundSentence rendered verbatim); TC-1233-52 (e) (the PUT carries
  // Discovery.installationId, 4242 in the fixture)
  test('one DEPLOY click beside the exact scope runs the five steps in order', async () => {
    const h = harness();
    await open(h);
    assert.match(body().textContent ?? '', /Pick at least one node, then connect GitHub\./);
    // TC-1233-33, F-1233-96: before anything is pasted, the GITHUB section
    // starts with A3's private-App line and its link.
    assert.equal(h.discovers.length, 0);
    const github = body().querySelector('[data-panel="github"]') as HTMLElement;
    assert.ok((github.textContent ?? '').startsWith('API-PRIVATE: The GitHub App must be private.'), github.textContent ?? '');
    const privateLink = github.querySelector('a');
    assert.equal(privateLink?.getAttribute('href'), STATEMENTS.privateAppDoc.url);
    assert.match(privateLink?.textContent ?? '', /API-DOC: Making a GitHub App public or private/);
    await tickFour();
    assert.match(body().textContent ?? '', /Connect GitHub to deploy\./);
    await choose(field<HTMLSelectElement>('Coordinator node'), 'pi-03');
    await connect();
    const text = body().textContent ?? '';
    // The private-App line, the found sentence, the scope box and each boundary.
    assert.match(text, /API-PRIVATE: The GitHub App must be private\./);
    assert.match(text, /PRIVATE APP/);
    assert.match(text, /API-FOUND: an organization with runner groups\./); // TC-1233-07
    const scope = body().querySelector('[data-panel="scope"]')?.textContent ?? '';
    assert.match(scope, /hollow-pine-labs\/api-7, hollow-pine-labs\/web-7\. Public repositories: 0\./);
    assert.match(scope, /metadata \(read\), organization_self_hosted_runners \(write\)/);
    assert.ok(Array.from(body().querySelectorAll('[data-panel="scope"] a')).some((a) => a.getAttribute('href') === 'https://docs.github.com/perm'));
    const lines = body().querySelector('[data-panel="boundaries"]')?.textContent ?? '';
    for (const s of ['API-GROUP-1', 'API-GROUP-2', 'API-FORK', 'API-PUBLIC-NOT-YET']) assert.match(lines, new RegExp(s));
    const boundaryLinks = Array.from(body().querySelectorAll('[data-panel="boundaries"] a')).map((a) => a.getAttribute('href'));
    // TC-1233-33, F-1233-96: the private-group rule and the fork rule each carry the api's link.
    assert.deepEqual(boundaryLinks, [STATEMENTS.privateGroupDoc.url, 'https://docs.github.com/forks']);
    assertAbsent(body().querySelector('[aria-label="Public runner group"]'), 'a public group control renders');
    // TC-1233-27: the network line from A3, and no switch control.
    assert.match(text, /Network: GitHub only\. Home network, mesh and console stay off\. Change them on the pool's page\./);
    assertAbsent(body().querySelector('[aria-label^="HOME NETWORK"]'), 'a switch renders');
    // No acknowledgement checkbox, PREVIEW or CONNECT.
    assert.throws(() => button(body(), 'PREVIEW'));
    assert.throws(() => button(body(), 'CONNECT AND ACCEPT THESE PERMISSIONS'));
    const boxes = Array.from(body().querySelectorAll('input[type="checkbox"]')).filter((b) => !b.closest('[data-panel="nodes"]'));
    assert.equal(boxes.length, 0, 'a checkbox outside the node list');
    assert.equal(deployBtn().disabled, false);
    assert.match(text, /Accepts the permissions and scope above\./);

    await click(deployBtn());
    assert.deepEqual(names(h).filter((n) => n !== 'discover'), ['install', 'put', 'runner_pool.set_members', 'runner_pool.set_limit', 'deployApp', 'awaitJob', 'status']);
    const arg = (name: string) => h.log.find((l) => l.name === name)!.args;
    assert.deepEqual(arg('install'), ['github-runner-pool', { targetNode: 'pi-03', name: 'github-runner-pool' }]);
    assert.deepEqual(arg('put'), [
      APP,
      // TC-1233-52 (e): the discovered installation, never typed.
      { clientId: 'Iv23liQ7', installationId: 4242, privateKey: KEY, scope: 'organization', scaleSetName: 'rasputin-arm64', privateRunnerGroupId: 7, acknowledgeResidualPrivilege: true },
    ]);
    assert.deepEqual(arg('runner_pool.set_members'), [{ appId: APP, arch: 'arm64', nodeIds: ['pi-02', 'pi-03', 'pi-04', 'pi-05'] }]);
    assert.deepEqual(arg('runner_pool.set_limit'), [{ appId: APP, maxRunning: 4 }]);
    assert.deepEqual(arg('deployApp'), [APP]);
    assert.ok(!h.log.some((l) => /network/.test(l.name)), 'a request touched the network');
    assertAbsent(body().querySelector('[role="dialog"][aria-label="Confirm"]'), 'a modal opened');
    assert.equal(body().querySelectorAll('[role="dialog"]').length, 1, 'only the drawer is a dialog');
  });

  // TC-1233-33, F-1233-17: a held preview for another group disables DEPLOY and hides the old scope.
  test('while a new group is previewed, DEPLOY is disabled and the old members are not the scope', async () => {
    const groups = discoveryOf({
      runnerGroups: [
        { id: 7, name: 'group-a', visibility: 'selected', privateFit: '', publicFit: '' },
        { id: 8, name: 'group-b', visibility: 'selected', privateFit: '', publicFit: '' },
      ],
    });
    const h = harness();
    h.next.push(Promise.resolve(groups));
    await open(h);
    await tickFour();
    await connect();
    assert.equal(h.discovers.length, 1, 'two fitting groups: nothing preselected');
    // F-1233-95: nothing is in flight, so DEPLOY asks for the group.
    assert.equal(deployBtn().disabled, true);
    assert.match(body().textContent ?? '', /Choose the runner group the pool runs for\./);
    assert.doesNotMatch(body().textContent ?? '', /Reading what this selection/);
    await choose(field<HTMLSelectElement>('Private runner group'), '7');
    assert.equal(deployBtn().disabled, false);
    const b = held<GitHubDiscovery>();
    h.next.push(b.promise);
    await choose(field<HTMLSelectElement>('Private runner group'), '8');
    assert.equal(deployBtn().disabled, true);
    assert.doesNotMatch(body().textContent ?? '', /api-7/);
    b.resolve(previewOf(8));
    await settle();
    assert.match(body().querySelector('[data-panel="scope"]')?.textContent ?? '', /api-8/);
    assert.equal(deployBtn().disabled, false);
    await click(deployBtn());
    const put = h.log.find((l) => l.name === 'put')!.args[1] as GitHubAppRequest;
    assert.equal(put.privateRunnerGroupId, 8);
    assert.equal(put.acknowledgeResidualPrivilege, true);
  });

  // TC-1233-60
  for (const [step, fail, label, sentence] of [
    ['install', 'install', 'ADD THE APP', 'API-NAME-TAKEN: an app with that name already exists.'],
    ['bind', 'put', 'STORE THE KEY AND CONNECT GITHUB', 'API-GITHUB-UNAVAILABLE: GitHub did not answer.'],
    ['members', 'runner_pool.set_members', 'SET THE NODES', 'API-BMC-UNREAD: the nodes were not changed.'],
    ['limit', 'runner_pool.set_limit', 'SET THE LIMIT TO 4 JOBS', 'API-LIMIT: the limit was not changed.'],
    ['deploy', 'awaitJob', 'START THE COORDINATOR ON PI-03', 'API-DEPLOY: the deploy failed.'],
  ] as const) {
    test(`a failed ${step} step shows the api's sentence and RETRY runs from it`, async () => {
      const h = harness();
      await open(h);
      await tickFour();
      await choose(field<HTMLSelectElement>('Coordinator node'), 'pi-03');
      await connect();
      h.fail[fail] =
        fail === 'install' || fail === 'put'
          ? () => Promise.reject(new ApiError('x', fail === 'install' ? 409 : 503, sentence))
          : () => Promise.resolve(job('failed', sentence));
      await click(deployBtn());
      const order = ['install', 'bind', 'members', 'limit', 'deploy'];
      const at = order.indexOf(step);
      for (const [i, s] of order.entries()) {
        const row = body().querySelector(`[data-step="${s}"]`) as HTMLElement;
        assert.equal(row.getAttribute('data-state'), i < at ? 'done' : i === at ? 'failed' : 'waiting', s);
      }
      assert.equal(body().querySelector(`[data-step="${step}"] [data-why]`)?.textContent, sentence);
      const retry = button(body(), `↻ RETRY FROM ${label}`);
      assert.equal(body().textContent?.includes('The key is already stored'), at > 1);
      delete h.fail[fail];
      const before = h.log.length;
      await click(retry);
      const after = h.log.slice(before);
      const puts = after.filter((l) => l.name === 'put');
      if (at <= 1) {
        // Nothing stored yet: RETRY sends the key still held.
        assert.equal(puts.length, 1);
        assert.equal((puts[0].args[1] as GitHubAppRequest).privateKey, KEY);
      } else {
        assert.equal(puts.length, 0, 'RETRY bound again after the key was stored');
        assert.ok(!JSON.stringify(after).includes(NEEDLE), 'a later request carried the key');
      }
      if (at === 0) assert.equal(after.filter((l) => l.name === 'install').length, 1);
      else assert.equal(after.filter((l) => l.name === 'install').length, 0, 'a second app was added');
      assert.ok(body().querySelector('[data-panel="done"]'), 'RETRY did not reach done');
    });
  }

  // TC-1233-60: unmounting mid-step stops waiting and sends nothing more.
  test('closing the drawer mid-step stops the wait and sends no further call', async () => {
    const h = harness();
    await open(h);
    await tickFour();
    await connect();
    const wait = held<Job>();
    let aborted = false;
    h.runJob = (kind, spec, signal) => {
      h.log.push({ name: kind, args: [spec] });
      signal?.addEventListener('abort', () => {
        aborted = true;
        const e = new Error('stopped');
        e.name = 'AbortError';
        wait.reject(e);
      });
      return wait.promise;
    };
    await mounted!.unmount();
    mounted = undefined;
    await open(h);
    await tickFour();
    await connect();
    await click(deployBtn());
    assert.equal(names(h).filter((n) => n !== 'discover').at(-1), 'runner_pool.set_members');
    const count = h.log.length;
    await mounted!.unmount();
    mounted = undefined;
    await settle();
    assert.equal(aborted, true);
    assert.equal(h.log.length, count);
  });

  // TC-1233-68, TC-1233-37 (the drawer's half)
  test('the done state says what was deployed and gives the runs-on lines to copy', async () => {
    const h = harness();
    await open(h);
    await tickFour();
    await connect();
    await click(deployBtn());
    const done = body().querySelector('[data-panel="done"]')?.textContent ?? '';
    assert.match(done, /Deployed github-runner-pool: 4 arm64 nodes, up to 4 jobs at once\./);
    assert.match(done, /No worker runs while no job is waiting\./);
    assert.match(done, /API-EXACT/);
    assert.match(done, /API-ARCH/);
    assert.doesNotMatch(done, /API-PUBLIC:/);
    assert.match(done, /Network: GitHub only\. Home network, mesh and console are off\./);
    const yaml = body().querySelector('[data-yaml="private"]')?.textContent ?? '';
    assert.match(yaml, /runs-on: rasputin-arm64\n[\s\S]*= aarch64/);
    assert.equal(await copied(field('Copy the runs-on example'), click), yaml);
    const open_ = Array.from(body().querySelectorAll('a')).find((a) => a.textContent === "OPEN THE POOL'S PAGE");
    assert.equal(open_?.getAttribute('href'), `/apps/runner-pool?id=${APP}`);
    assert.ok(button(body(), 'CLOSE'));
  });

  // TC-1233-62
  test('an unfinished app of this tile gets one line to its page; the rest get none', async () => {
    const unfinished = appOf({ id: 'U1', name: 'ci-half' });
    const h = harness({ listApps: async () => [appOf({ id: 'D1', lastDeployed: '2027-01-01T00:00:00Z' }), appOf({ id: 'O1', sourceTile: 'other' }), unfinished] });
    await open(h);
    const link = Array.from(body().querySelectorAll('a')).find((a) => a.textContent?.startsWith('Finish it'));
    assert.equal(link?.getAttribute('href'), '/apps/runner-pool?id=U1');
    assert.match(body().textContent ?? '', /ci-half from this tile is not set up yet\./);
    await mounted!.unmount();
    mounted = undefined;
    for (const listApps of [async () => [appOf({ lastDeployed: 'x' }), appOf({ id: 'O', sourceTile: 'other' })], async () => Promise.reject(new Error('down'))]) {
      const h2 = harness({ listApps });
      await open(h2);
      assertAbsent(Array.from(body().querySelectorAll('a')).find((a) => a.textContent?.startsWith('Finish it')), 'an unfinished line rendered');
      await tickFour();
      await connect();
      assert.equal(deployBtn().disabled, false, 'a failed listApps changed DEPLOY');
      await mounted!.unmount();
      mounted = undefined;
    }
  });

  // TC-1233-66
  for (const [label, answer] of [
    ['a Default-only organization', () => Promise.resolve(discoveryOf({ found: 'organization_without_runner_groups', foundSentence: 'API-DEFAULT-ONLY: create a runner group.', runnerGroups: [] }))],
    ['a public App', () => Promise.reject(new ApiError('x', 422, 'API-PUBLIC-APP: the App is public. Make it private.'))],
    ['a permissions difference', () => Promise.reject(new ApiError('x', 422, 'API-PERMISSIONS: the App is missing metadata read.'))],
  ] as const) {
    test(`CHECK AGAIN beside ${label} sends one discover with the held key`, async () => {
      const h = harness();
      h.next.push(answer);
      await open(h);
      await tickFour();
      await connect();
      assert.equal(h.discovers.length, 1);
      assert.equal(deployBtn().disabled, true);
      await click(button(body(), 'CHECK AGAIN'));
      assert.equal(h.discovers.length, 3, 'CHECK AGAIN, then the preview of the now fitting group');
      assert.deepEqual(h.discovers[1], { clientId: 'Iv23liQ7', privateKey: KEY });
      assert.throws(() => button(body(), 'CHECK AGAIN'), 'CHECK AGAIN beside a success');
      assert.equal(deployBtn().disabled, false);
    });
  }

  // TC-1233-67, TC-1233-46 (c)
  test('read and discover failures show their sentence where they happened, and DEPLOY stays disabled', async () => {
    const logged: unknown[] = [];
    const real = { log: console.log, warn: console.warn, error: console.error };
    console.log = console.warn = console.error = (...a: unknown[]) => void logged.push(a);
    try {
      const h = harness({ getNewPoolCandidates: () => Promise.reject(new ApiError('x', 500, 'API-POOLS-FAILED: the nodes could not be read.')) });
      await open(h);
      assert.match(body().textContent ?? '', /API-POOLS-FAILED/);
      assertAbsent(body().querySelector('[data-panel="nodes"]'), 'a list renders beside the failure');
      assert.equal(deployBtn().disabled, true);
      await mounted!.unmount();
      mounted = undefined;

      await open(harness({ getNewPoolCandidates: () => Promise.reject(new ApiError('x', 403, 'route not permitted')) }));
      assert.match(body().textContent ?? '', /You need the nodes\.read permission to choose the nodes\./);
      await mounted!.unmount();
      mounted = undefined;

      for (const [status, s] of [
        [422, 'API-PUBLIC-APP'],
        [503, 'API-GITHUB-UNAVAILABLE'],
        [400, 'API-KEY-INVALID'],
        [400, 'API-IDS-INVALID'],
      ] as const) {
        const h2 = harness();
        h2.next.push(() => Promise.reject(new ApiError('x', status, s)));
        await open(h2);
        await tickFour();
        await connect();
        const refusal = body().querySelector('[data-panel="refusal"]')?.textContent ?? '';
        assert.match(refusal, new RegExp(s));
        assertAbsent(body().querySelector('[data-panel="scope"]'), 'a scope box beside a refusal');
        assert.equal(deployBtn().disabled, true, s);
        await mounted!.unmount();
        mounted = undefined;
      }

      const h3 = harness();
      h3.next.push(Promise.resolve(discoveryOf()), Promise.resolve(discoveryOf({ previewRefusal: { reason: 'group_public', message: 'API-PREVIEW-REFUSED: the group allows public repositories.' } })));
      await open(h3);
      await tickFour();
      await connect();
      assert.match(body().querySelector('[data-panel="scope"]')?.textContent ?? '', /API-PREVIEW-REFUSED/);
      assert.equal(deployBtn().disabled, true);
    } finally {
      Object.assign(console, real);
    }
    assert.deepEqual(logged, [], 'the browser logged');
  });

  // TC-1233-31 (the drawer)
  test('each missing operation is named and DEPLOY stays disabled; a viewer gets no enabled DEPLOY', async () => {
    const h = harness();
    await open(h, OWNER_OPS.filter((o) => o !== 'app.deploy'));
    await tickFour();
    await connect();
    assert.match(body().textContent ?? '', /You need the app\.deploy permission to deploy\./);
    assert.equal(deployBtn().disabled, true);
    await mounted!.unmount();
    mounted = undefined;
    const viewer = harness();
    await open(viewer, ['apps.read', 'catalog.read']);
    assert.equal(deployBtn().disabled, true);
    assert.match(body().textContent ?? '', /You need the nodes\.read permission to choose the nodes\./);
    assert.ok(!viewer.log.some((l) => l.name === 'getNewPoolCandidates'), 'the list was read without nodes.read');
    for (const op of ['catalog.install', 'app.set_secret', 'runner_pool.set_members', 'runner_pool.set_limit', 'app.deploy', 'nodes.read']) {
      assert.match(body().textContent ?? '', new RegExp(`You need the ${op.replace('.', '\\.')} permission to deploy`), op);
    }
  });
});

