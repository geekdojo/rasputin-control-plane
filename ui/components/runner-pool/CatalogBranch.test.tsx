// The DOM must exist before react-dom loads: keep this import first.
import { button, click, json, render, stubFetch, type Call, type Rendered } from '../../test/dom';
import { assertAbsent } from '../../test/dom-assert';
import assert from 'node:assert/strict';
import { afterEach, describe, test } from 'node:test';
import AppCatalogPage from '../../app/(authed)/app-catalog/page';
import { MeContext } from '../../lib/me-context';
import type { CatalogTile } from '../../lib/types';
import { CANDIDATES, meWith, NODES, OFF, OWNER_OPS, STATEMENTS } from './fixtures.test-util';

// TC-1233-69: the catalog page's one branch (geekdojo/geekdojo-brain#1233). A
// tile whose requires include tile.runner-pool opens the deploy drawer; every
// other tile opens the install drawer as before.

const POOL: CatalogTile = {
  id: 'github-runner-pool',
  name: 'GitHub Actions runner pool',
  tagline: 'Run your GitHub Actions jobs on your own nodes.',
  collection: 'essentials',
  arch: 'arm64',
  ramFloorMB: 256,
  exposureDefault: 'lan-only',
  ports: [],
  requires: ['tile.runner-pool'],
};
const OTHER: CatalogTile = { ...POOL, id: 'grafana', name: 'grafana', tagline: 'Dashboards.', requires: [] };

let cleanup: Array<() => void | Promise<void>> = [];
afterEach(async () => {
  for (const c of cleanup.reverse()) await c();
  cleanup = [];
});

/** The catalog page over a fake api, counting the sockets it opens. */
async function page(): Promise<{ r: Rendered; calls: Call[]; sockets: () => number }> {
  const f = stubFetch((c: Call) => {
    if (c.method === 'GET' && c.url === '/api/catalog') return json(200, [POOL, OTHER]);
    if (c.method === 'GET' && c.url === '/api/nodes') return json(200, NODES);
    if (c.method === 'GET' && c.url === '/api/apps') return json(200, []);
    if (c.method === 'GET' && c.url === '/api/runner-pool/candidates')
      return json(200, { candidates: CANDIDATES, reach: OFF, egressModes: [], maxMembers: 64, maxMembersSentence: 's', statements: STATEMENTS });
    return undefined;
  });
  cleanup.push(f.restore);
  const g = globalThis as unknown as { WebSocket: new (...a: unknown[]) => unknown };
  const Real = g.WebSocket;
  let opened = 0;
  g.WebSocket = class extends (Real as new (...a: unknown[]) => object) {
    constructor(...a: unknown[]) {
      super(...a);
      opened++;
    }
  };
  cleanup.push(() => void (g.WebSocket = Real));
  const r = await render(
    <MeContext.Provider value={meWith(OWNER_OPS)}>
      <AppCatalogPage />
    </MeContext.Provider>,
  );
  cleanup.push(r.unmount);
  return { r, calls: f.calls, sockets: () => opened };
}

describe('the catalog page branch', () => {
  test('the runner pool tile opens DeployDrawer with the page nodes, and no second socket', async () => {
    const { r, calls, sockets } = await page();
    const before = sockets();
    const reads = () => calls.filter((c) => c.url === '/api/nodes').length;
    const readsBefore = reads();
    await click(button(r.container, 'Install GitHub Actions runner pool'));
    // DeployDrawer: its coordinator picker over the page's targets and its node list.
    const coord = document.querySelector('[aria-label="Coordinator node"]') as HTMLSelectElement;
    assert.ok(coord, 'no deploy drawer');
    assert.ok(Array.from(coord.options).some((o) => o.value === 'pi-01'));
    assert.ok(!Array.from(coord.options).some((o) => o.value === 'n100-a'), 'an amd64 node offered for an arm64 tile');
    assert.equal(document.querySelector('[data-node="pi-02"] [data-runs]')?.textContent, 'grafana, uptime-kuma', 'rows read the page nodes');
    // No InstallDrawer: its INSTALL would be a second button of the tile card's label.
    assert.equal(document.querySelectorAll('button[aria-label="Install GitHub Actions runner pool"]').length, 1, 'an install drawer');
    assert.equal(sockets(), before, 'the drawer opened a socket');
    // The page reads the nodes once more as any drawer opens (refreshNodes,
    // geekdojo/geekdojo-brain#1229); the drawer itself reads them never.
    assert.equal(reads(), readsBefore + 1, 'the drawer read the nodes again');
    // onClose closes it.
    await click(button(document.body, 'Close'));
    assertAbsent(document.querySelector('[aria-label="Coordinator node"]'), 'the drawer stayed open');
  });

  test('every other tile opens InstallDrawer as before', async () => {
    const { r } = await page();
    await click(button(r.container, 'Install grafana'));
    assertAbsent(document.querySelector('[aria-label="Coordinator node"]'), 'a deploy drawer for an ordinary tile');
    assert.ok(Array.from(document.querySelectorAll('button[aria-label="Install grafana"]')).length >= 2, 'no install drawer');
  });
});
