// The DOM must exist before react-dom loads: keep this import first.
import { button, click, json, render, stubFetch, type, type Call, type Rendered } from './dom';
import assert from 'node:assert/strict';
import { afterEach, describe, test } from 'node:test';
import type { ReactElement } from 'react';
import type { App, Node } from '../lib/types';
import AppCatalogPage from '../app/(authed)/app-catalog/page';
import { ComposeChangeModal } from '../components/ComposeChangeModal';

// geekdojo/geekdojo-brain#1153 on the real catalog page and the real EDIT
// COMPOSE modal: the HTTPS box under the web port, what each form sends as
// the contract's webTls, and a coded refusal shown in the api's words.

const BOX = 'The app serves HTTPS on its web port';
const LABEL = 'THE APP SERVES HTTPS ON THIS PORT';
const SENTENCE = 'The app can serve HTTPS only on a web port, so set a web port to turn on HTTPS for it.';
const APP_ID = '01JAPPID0000000000000000AB';

const NODE: Node = {
  id: 'node-1',
  role: 'compute',
  hostname: 'node-1',
  agentVersion: 'dev',
  firstSeen: '2026-11-22T00:00:00Z',
  lastSeen: '2026-11-22T00:00:00Z',
  status: 'online',
};

function makeApp(over: Partial<App> = {}): App {
  return {
    id: APP_ID,
    name: 'ae2',
    composeYaml: 'services:\n  web:\n    image: me/ae2\n',
    targetNode: 'node-1',
    lastStatus: 'running',
    createdAt: '2026-11-22T00:00:00Z',
    updatedAt: '2026-11-22T00:00:00Z',
    ...over,
  };
}

let cleanup: Array<() => void | Promise<void>> = [];
afterEach(async () => {
  for (const c of cleanup.reverse()) await c();
  cleanup = [];
});

async function mount(ui: ReactElement, f: { restore: () => void }): Promise<Rendered> {
  cleanup.push(f.restore);
  const r = await render(ui);
  cleanup.push(r.unmount);
  return r;
}

function byLabel<T extends Element>(label: string): T {
  const el = document.querySelector(`[aria-label="${label}"]`);
  assert.ok(el, `no element labelled ${label}`);
  return el as T;
}

function sent(calls: Call[], method: string): Record<string, unknown>[] {
  return calls.filter((c) => c.method === method).map((c) => JSON.parse(c.body!) as Record<string, unknown>);
}

async function openCreate(answer: (c: Call) => Response = () => json(201, makeApp())): Promise<Call[]> {
  const f = stubFetch((c: Call) => {
    if (c.method === 'GET' && c.url === '/api/catalog') return json(200, []);
    if (c.method === 'GET' && c.url === '/api/nodes') return json(200, [NODE]);
    if (c.method === 'POST' && c.url === '/api/apps') return answer(c);
    return undefined;
  });
  const r = await mount(<AppCatalogPage />, f);
  await click(button(r.container, 'NEW CUSTOM APP'));
  return f.calls;
}

async function fill(port: string): Promise<void> {
  await type(byLabel<HTMLInputElement>('App name'), 'ae2');
  await type(byLabel<HTMLTextAreaElement>('Docker Compose YAML') as unknown as HTMLInputElement, 'services: {}');
  if (port) await type(byLabel<HTMLInputElement>('Web port'), port);
}

async function openModal(app: App, answer?: (c: Call) => Response): Promise<Call[]> {
  const f = stubFetch((c: Call) => {
    if (c.method === 'PUT' && c.url === `/api/apps/${APP_ID}/compose`) return answer ? answer(c) : json(202, { id: 'job', status: 'pending' });
    if (c.method === 'GET' && c.url === `/api/apps/${APP_ID}/volumes`) return json(200, { appId: APP_ID, appName: app.name, classified: true, volumes: [] });
    return undefined;
  });
  await mount(<ComposeChangeModal app={app} kind="edit" onFinished={() => {}} onClose={() => {}} />, f);
  return f.calls;
}

describe('the HTTPS box on the create drawer', () => {
  // TC-1153-23
  test('ticked sends webTls true beside the port', async () => {
    const calls = await openCreate();
    assert.ok(document.body.textContent?.includes(LABEL));
    const box = byLabel<HTMLInputElement>(BOX);
    assert.equal(box.checked, false);
    await fill('8443');
    await click(box);
    await click(button(document.body, 'ADD APP'));
    assert.deepEqual(sent(calls, 'POST'), [{ name: 'ae2', targetNode: 'node-1', composeYaml: 'services: {}', webPort: 8443, webTls: true }]);
  });

  // TC-1153-23
  test('unticked leaves the key out', async () => {
    const calls = await openCreate();
    await fill('8443');
    await click(button(document.body, 'ADD APP'));
    const [body] = sent(calls, 'POST');
    assert.equal('webTls' in body, false);
  });

  // TC-1153-23
  test('a coded refusal shows the api sentence as is', async () => {
    await openCreate(() => json(400, { error: SENTENCE, code: 'web_tls_without_port', correlationId: 'x' }));
    await fill('');
    await click(byLabel<HTMLInputElement>(BOX));
    await click(button(document.body, 'ADD APP'));
    const alert = document.querySelector('[role="alert"]');
    assert.ok(alert, 'no error shown');
    assert.equal((alert.textContent ?? '').trim(), SENTENCE);
  });
});

describe('the HTTPS box on the edit modal', () => {
  // TC-1153-23
  test('starts from the stored flag and sends nothing while unchanged', async () => {
    const app = makeApp({ publishedPort: 8443, webTls: true });
    const calls = await openModal(app);
    assert.equal(byLabel<HTMLInputElement>(BOX).checked, true);
    await click(button(document.body, 'REDEPLOY'));
    const [body] = sent(calls, 'PUT');
    assert.equal('webTls' in body, false);
  });

  // TC-1153-23
  test('sends the flag when changed, either way', async () => {
    for (const [stored, want] of [
      [true, false],
      [false, true],
    ] as const) {
      const app = makeApp({ publishedPort: 8443, webTls: stored || undefined });
      const calls = await openModal(app);
      const box = byLabel<HTMLInputElement>(BOX);
      assert.equal(box.checked, stored);
      await click(box);
      await click(button(document.body, 'REDEPLOY'));
      assert.deepEqual(sent(calls, 'PUT'), [{ composeYaml: app.composeYaml, webPort: 8443, webTls: want }]);
      for (const c of cleanup.reverse()) await c();
      cleanup = [];
    }
  });

  // TC-1153-23
  test('a coded refusal shows the api sentence as is', async () => {
    const app = makeApp();
    await openModal(app, () => json(400, { error: SENTENCE, code: 'web_tls_without_port', correlationId: 'x' }));
    await click(byLabel<HTMLInputElement>(BOX));
    await click(button(document.body, 'REDEPLOY'));
    const alert = document.querySelector('[role="alert"]');
    assert.ok(alert, 'no alert');
    assert.equal(alert.textContent, SENTENCE);
  });
});
