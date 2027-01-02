// The DOM must exist before react-dom loads: keep this import first.
import { render, settle, stubFetch, stubWebSocket, type, json, type Call } from './dom';
import { win } from './dom-globals';
import assert from 'node:assert/strict';
import { afterEach, describe, test } from 'node:test';
import { act } from 'react';
import { BMC_HOST_POOL_LINE, BMCSection } from '../components/settings/BMCSection';

// TC-1229-69 (geekdojo/geekdojo-brain#1229): the BMC settings show, under
// the host select, what making a board running a runner pool's CI job the
// BMC host does to that job, from the first load: no reload on select, so
// the form keeps what the owner typed.

const cleanups: Array<() => Promise<void> | void> = [];
afterEach(async () => {
  while (cleanups.length) await cleanups.pop()?.();
});

const WARNING = 'Making x the BMC host ends the CI job running on it now. GitHub marks that job failed, which can take about 10 minutes.';
const NODES = ['n1', 'x', 'y'].map((id) => ({ id, role: 'compute', hostname: id, agentVersion: 'v', firstSeen: '', lastSeen: '' }));
const BACKENDS = [
  { kind: 'bitscope', label: 'BitScope', status: 'available' },
  { kind: 'turingpi', label: 'Turing Pi', status: 'available' },
];

async function mount(config: Record<string, unknown>) {
  const ws = stubWebSocket();
  const f = stubFetch(({ url }: Call) => {
    if (url.endsWith('/api/bmc/backends')) return json(200, BACKENDS);
    if (url.endsWith('/api/bmc/config')) return json(200, config);
    if (url.endsWith('/api/nodes')) return json(200, NODES);
    return undefined;
  });
  const r = await render(<BMCSection />);
  cleanups.push(() => r.unmount(), f.restore, ws.restore);
  return { r, calls: f.calls };
}

async function choose(select: HTMLSelectElement, value: string) {
  await act(async () => {
    const setter = Object.getOwnPropertyDescriptor(Object.getPrototypeOf(select), 'value')?.set;
    setter?.call(select, value);
    select.dispatchEvent(new win.Event('change', { bubbles: true }) as unknown as Event);
  });
  await settle();
}

const configReads = (calls: Call[]) => calls.filter((c) => c.url.endsWith('/api/bmc/config') && c.method === 'GET').length;

describe('TC-1229-69 the BMC host warning', () => {
  for (const c of [
    { backend: 'bitscope', field: '#bmc-unlock', typed: 'UnLockMe-typed' },
    { backend: 'turingpi', field: '#bmc-password', typed: 'turing-typed' },
  ]) {
    test(`${c.backend}: selecting the busy board shows the api's sentence and keeps the form`, async () => {
      const { r, calls } = await mount({ backend: c.backend, hostNodeId: 'n1', config: {}, hostJobWarnings: { x: WARNING } });
      const host = r.container.querySelector('#bmc-host-node') as HTMLSelectElement;
      assert.ok(host, 'no host select');
      assert.ok(!(r.container.textContent ?? '').includes(WARNING), 'the warning shows for a free host');
      const field = r.container.querySelector(c.field) as HTMLInputElement;
      await type(field, c.typed);
      await choose(host, 'x');
      assert.ok((r.container.textContent ?? '').includes(WARNING), r.container.textContent ?? '');
      assert.equal(configReads(calls), 1, 'the config was read again on select');
      assert.equal((r.container.querySelector('#bmc-host-node') as HTMLSelectElement).value, 'x');
      assert.equal((r.container.querySelector(c.field) as HTMLInputElement).value, c.typed);
      await choose(host, 'y');
      assert.ok(!(r.container.textContent ?? '').includes(WARNING), 'the warning stayed for a board with no entry');
    });
  }

  test('no hostJobWarnings: no warning, the form as on main', async () => {
    const { r } = await mount({ backend: 'bitscope', hostNodeId: 'n1', config: {} });
    await choose(r.container.querySelector('#bmc-host-node') as HTMLSelectElement, 'x');
    assert.ok(!(r.container.textContent ?? '').includes('CI job'));
  });
});

// F1233_BMCCoord (geekdojo/geekdojo-brain#1233): a node running a runner
// pool's coordinator shows the api's refusal under the host select before
// APPLY, read on load like the job warning.
describe('F1233_BMCCoord the coordinator refusal', () => {
  const REFUSAL =
    "Node x runs the runner pool coordinator runners, so it cannot be the BMC host. Remove the coordinator's app, or choose another node.";

  test('selecting the coordinator node shows the sentence; another node does not', async () => {
    const { r, calls } = await mount({ backend: 'bitscope', hostNodeId: 'n1', config: {}, hostRefusals: { x: REFUSAL } });
    const host = r.container.querySelector('#bmc-host-node') as HTMLSelectElement;
    assert.ok(!(r.container.textContent ?? '').includes(REFUSAL), 'the refusal shows for another host');
    await choose(host, 'x');
    assert.ok((r.container.textContent ?? '').includes(REFUSAL), r.container.textContent ?? '');
    assert.equal(configReads(calls), 1, 'the config was read again on select');
    await choose(host, 'y');
    assert.ok(!(r.container.textContent ?? '').includes(REFUSAL), 'the refusal stayed for a node with no entry');
  });
});

// F1233_BMCCoord (geekdojo/geekdojo-brain#1233): before a BMC host is chosen
// or moved, one line says the node picked is kept out of runner pools for
// good. Keeping the recorded host shows no line.
describe('F1233_BMCCoord the BMC host pool line', () => {
  const has = (el: HTMLElement) => (el.textContent ?? '').includes(BMC_HOST_POOL_LINE);

  test('moving the host shows the line; keeping the recorded host does not', async () => {
    const { r } = await mount({ backend: 'bitscope', hostNodeId: 'n1', config: {} });
    assert.ok(!has(r.container), 'the line shows with the recorded host kept');
    await choose(r.container.querySelector('#bmc-host-node') as HTMLSelectElement, 'x');
    assert.ok(has(r.container), r.container.textContent ?? '');
    await choose(r.container.querySelector('#bmc-host-node') as HTMLSelectElement, 'n1');
    assert.ok(!has(r.container), 'the line stayed after choosing the recorded host again');
  });

  test('no host recorded: the line shows before one is chosen, and after', async () => {
    const { r } = await mount({ backend: 'bitscope', config: {} });
    assert.ok(has(r.container), r.container.textContent ?? '');
    await choose(r.container.querySelector('#bmc-host-node') as HTMLSelectElement, 'x');
    assert.ok(has(r.container), 'the line went once a host was chosen');
  });

  test('BMC off: no host select, no line', async () => {
    const { r } = await mount({ config: {} });
    assert.ok(!has(r.container), 'the line shows with the BMC off');
  });
});
