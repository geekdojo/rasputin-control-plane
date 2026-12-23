// The DOM must exist before react-dom loads: keep this import first.
import { button, click, json, render, stubFetch, stubWebSocket, type Call, type Route } from './dom';
import assert from 'node:assert/strict';
import { afterEach, describe, test } from 'node:test';
import ProfilePage from '../app/(authed)/profile/page';
import AccountPage from '../app/account/page';
import { AccountsScreen } from '../components/accounts/AccountsScreen';
import { NEEDS_ACCESS, NO_DEVICES } from '../components/profile/DevicesSection';
import { DEVICES_UNREAD, type MeshClientApp, type PersonDevice } from '../lib/devices';
import type { CurrentUser } from '../lib/auth';
import { MeContext } from '../lib/me-context';
import { accountsRoute, apiState, frames, KIM, ME, mountWith, socket } from './accounts-harness';
import { win } from './dom-globals';
import { ME_ACCOUNT, ME_PROFILE, pathOf, profileRoute } from './profile-fixtures';

// A person's own private-network devices (geekdojo/geekdojo-brain#1036):
// YOUR DEVICES and ADD A DEVICE on Profile and "Your account", and DEVICES
// in the person drawer. render() and click() run the forbidden-words scan.

const cleanups: Array<() => Promise<void> | void> = [];
afterEach(async () => {
  while (cleanups.length) await cleanups.pop()?.();
});

const SENTENCE = 'This removes the device from the private network. To use it there again, sign in on it again.';
const SIGNED_OUT = 'Signed out. Sign in on it again to use it.';
const DOWN = "The private network isn't answering right now. Try again in a moment.";
const LAPTOP: PersonDevice = { id: 'd-1', name: 'laptop', online: true, signedOut: false };
const PHONE: PersonDevice = { id: 'd-2', name: 'phone', online: true, signedOut: true };
const APP: MeshClientApp = {
  name: 'Meshling',
  install: 'curl -fsSL https://meshling.example/install.sh | sh && sudo meshling up --server=https://home1.local',
  server: 'https://home1.local',
  signIn: { windows: 'meshling login --server=https://home1.local', mac: '/Applications/Meshling.app/meshling login --server=https://home1.local' },
};

/** Profile's answers with devices() as the list, and removals confirmed, then accepted. */
function devicesRoute(devices: () => Response, client: () => Response = () => json(200, APP)): Route {
  return profileRoute(undefined, undefined, (c) => {
    const p = pathOf(c);
    if (c.method === 'GET' && p === '/api/me/devices') return devices();
    if (c.method === 'GET' && p === '/api/mesh/client') return client();
    if (c.method === 'DELETE') return removal(c);
    return undefined;
  });
}

const removal = (c: Call) =>
  JSON.parse(c.body ?? '{}').stateToken === 'tok-1' ? json(202, { job: 'job-1' }) : json(409, { error: SENTENCE, code: 'confirm_needed', stateToken: 'tok-1' });

/** Profile at the console, or "Your account" at the app door. */
async function mount(door: 'console' | 'app', route: Route, me: CurrentUser = door === 'console' ? ME_PROFILE : { ...ME_ACCOUNT, appAccess: 'user' }) {
  win.happyDOM.setURL(door === 'app' ? 'https://signin.home1.internal/account' : 'https://home1.local/profile');
  cleanups.push(() => win.happyDOM.setURL('http://localhost/'));
  const ws = stubWebSocket();
  cleanups.push(ws.restore);
  const api = stubFetch((c) => (pathOf(c) === '/api/auth/me' ? json(200, me) : route(c)));
  cleanups.push(api.restore);
  const r = await render(
    door === 'app' ? (
      <AccountPage />
    ) : (
      <MeContext.Provider value={me}>
        <ProfilePage />
      </MeContext.Provider>
    ),
  );
  cleanups.push(r.unmount);
  return { r, api, ws };
}

function section(root: ParentNode, id: string): HTMLElement {
  const s = root.querySelector(`#${id}`)?.closest('section');
  assert.ok(s, `no section #${id}`);
  return s as HTMLElement;
}

function device(root: ParentNode, id: string): HTMLElement {
  const el = root.querySelector(`[data-device="${id}"]`);
  assert.ok(el, `no device ${id}`);
  return el as HTMLElement;
}

const words = (el: Element) => (el.textContent ?? '').replace(/\s+/g, ' ');
const sent = (calls: Call[]) => calls.filter((c) => c.method === 'DELETE').map((c) => [pathOf(c), JSON.parse(c.body ?? '{}')]);
const reads = (calls: Call[], p: string) => calls.filter((c) => c.method === 'GET' && pathOf(c) === p).length;
const confirmDialog = () => document.querySelector('[role="dialog"][aria-label="CONFIRM"]') as Element;

describe('TC-1036-24 YOUR DEVICES', () => {
  for (const door of ['console', 'app'] as const) {
    test(`${door}: both devices with REMOVE, the signed-out one saying so in place of its online state`, async () => {
      const { r } = await mount(door, devicesRoute(() => json(200, [LAPTOP, PHONE])));
      assert.equal(words(device(r.container, 'd-1')), 'laptoponlineREMOVE');
      assert.equal(words(device(r.container, 'd-2')), `phone${SIGNED_OUT}REMOVE`);
      assert.equal(button(device(r.container, 'd-2'), 'REMOVE').disabled, false, 'REMOVE works on a signed-out device');
    });

    test(`${door}: REMOVE shows the api's sentence, and only CONFIRM resends with the token`, async () => {
      const { r, api } = await mount(door, devicesRoute(() => json(200, [LAPTOP, PHONE])));
      await click(button(device(r.container, 'd-1'), 'REMOVE'));
      assert.ok(words(confirmDialog()).includes(SENTENCE));
      assert.deepEqual(sent(api.calls), [['/api/me/devices/d-1', {}]], 'a token was sent before CONFIRM');
      await click(button(confirmDialog(), 'CONFIRM'));
      assert.deepEqual(sent(api.calls).slice(1), [['/api/me/devices/d-1', { stateToken: 'tok-1' }]]);
    });
  }

  test('a /ws/me frame reads the list again', async () => {
    let list = [LAPTOP, PHONE];
    const { r, api, ws } = await mount('console', devicesRoute(() => json(200, list)));
    const before = reads(api.calls, '/api/me/devices');
    list = [PHONE];
    for (const s of ws.on('/ws/me')) await s.message({ type: 'me.changed' });
    assert.equal(reads(api.calls, '/api/me/devices'), before + 1);
    assert.equal(r.container.querySelectorAll('[data-device]').length, 1);
  });

  test("a failed read shows the api's sentence and no empty-list message; an empty list says so", async () => {
    let answer = () => json(503, { error: DOWN, code: 'mesh_coordinator_unavailable' });
    const { r, ws } = await mount('console', devicesRoute(() => answer()));
    const text = () => words(section(r.container, 'your-devices'));
    assert.ok(text().includes(DOWN), text());
    assert.ok(!text().includes(NO_DEVICES), text());
    answer = () => json(200, []);
    for (const s of ws.on('/ws/me')) await s.message({ type: 'me.changed' });
    assert.ok(text().includes(NO_DEVICES), text());
    assert.ok(!text().includes(DOWN) && !text().includes(DEVICES_UNREAD), text());
  });
});

describe('TC-1036-25 ADD A DEVICE', () => {
  test('with access: the certificate, the app and where to get it, the address and each served command', async () => {
    const { r } = await mount('console', devicesRoute(() => json(200, [])));
    const s = section(r.container, 'add-a-device');
    assert.deepEqual(
      Array.from(s.querySelectorAll('ol > li')).map(words),
      [
        "If the device hasn't opened Rasputin before, open http://home1.local/trust on it and install the certificate.",
        `Install Meshling. On a phone, tablet or Mac, get it from the app store. On Windows, download it from the Meshling website. On Linux, run: ${APP.install}`,
        'Connect it to Rasputin.' +
          "Phone or tablet: in the app's account settings, choose the custom or alternate server option and enter https://home1.local." +
          `Windows: open Command Prompt and run: ${APP.signIn.windows}` +
          `Mac: open Meshling, then open Terminal and run: ${APP.signIn.mac}` +
          'Linux: the command in step 2 already did this.',
        'Sign in when it asks. The device appears here when you reload this page.',
      ],
    );
    assert.ok(words(s).includes('while it is on your home network'), words(s));
    assert.ok(!/away|anywhere|outside your home|remote/i.test(words(s)), 'a claim about working away from home');
  });

  test('app access none: only the sentence, and the steps are not read', async () => {
    const { r, api } = await mount('app', devicesRoute(() => json(200, [])), ME_ACCOUNT);
    assert.equal(NEEDS_ACCESS, 'Available once an administrator gives you access.');
    assert.equal(words(section(r.container, 'add-a-device')), `ADD A DEVICE${NEEDS_ACCESS}`);
    assert.equal(reads(api.calls, '/api/mesh/client'), 0);
  });

  test("steps the api can't serve show its sentence", async () => {
    const unset = "Adding devices by signing in isn't set up on this Rasputin.";
    const { r } = await mount('console', devicesRoute(() => json(200, []), () => json(503, { error: unset, code: 'mesh_signin_not_set_up' })));
    assert.equal(words(section(r.container, 'add-a-device')), `ADD A DEVICE${unset}`);
  });
});

describe('TC-1036-26 the person drawer', () => {
  const PATH = `/api/accounts/${KIM.id}/devices`;
  async function drawer(devices: () => Response) {
    const base = accountsRoute(apiState({ people: [ME, KIM] }));
    const m = await mountWith(
      `/settings/accounts?id=${KIM.id}`,
      (c) => (c.method === 'GET' && pathOf(c) === PATH ? devices() : c.method === 'DELETE' ? removal(c) : base(c)),
      <AccountsScreen go={() => {}} />,
    );
    cleanups.push(m.unmount);
    const d = document.querySelector(`[role="dialog"][aria-label="${KIM.username}"]`);
    assert.ok(d, 'the drawer');
    return { m, d, block: d.querySelector('[data-person-devices]') as HTMLElement };
  }

  test("both devices; REMOVE DEVICE confirms, and the followed Job's end reads the list again", async () => {
    const { m, block } = await drawer(() => json(200, [LAPTOP, PHONE]));
    assert.equal(words(device(block, 'd-1')), 'laptoponlineREMOVE DEVICE');
    assert.equal(words(device(block, 'd-2')), `phone${SIGNED_OUT}REMOVE DEVICE`);
    await click(button(device(block, 'd-2'), 'REMOVE DEVICE'));
    assert.ok(words(confirmDialog()).includes(SENTENCE));
    await click(button(confirmDialog(), 'CONFIRM'));
    assert.deepEqual(sent(m.calls), [
      [`${PATH}/d-2`, {}],
      [`${PATH}/d-2`, { stateToken: 'tok-1' }],
    ]);
    const before = reads(m.calls, PATH);
    await frames(socket('/ws/jobs'), { type: 'succeeded', jobId: 'job-1', ts: '' });
    assert.equal(reads(m.calls, PATH), before + 1, 'the list was not read again');
  });

  test("a list that can't be read shows the api's sentence, and the rest of the drawer works", async () => {
    const { m, d, block } = await drawer(() => json(503, { error: DOWN, code: 'mesh_coordinator_unavailable' }));
    assert.equal(words(block), `DEVICES${DOWN}`);
    await click(button(d, 'SIGN OUT EVERYWHERE'));
    assert.equal(m.calls.filter((c) => c.method === 'POST' && pathOf(c) === '/api/accounts/jobs').length, 1);
  });
});
