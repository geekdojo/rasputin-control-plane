// The DOM must exist before react-dom loads: keep this import first.
import { button, click, json, type Call } from './dom';
import assert from 'node:assert/strict';
import { assertAbsent } from './dom-assert';
import { afterEach, describe, test } from 'node:test';
import AccountsLayout from '../app/(authed)/settings/accounts/layout';
import { AccountsScreen } from '../components/accounts/AccountsScreen';
import { PolicyTab } from '../components/accounts/PolicyTab';
import { ACCOUNTS_TABS } from '../components/accounts/routes';
import type { PersonNetworkView } from '../lib/radius';
import { accountsRoute, apiState, KIM, MAYA, ME, mountWith, radiusDeps, RADIUS_OFF, RADIUS_ON, withRadius, type ApiState, type Mounted } from './accounts-harness';
import { MeContext } from '../lib/me-context';
import { ME_ADMIN } from './me-fixtures';

// geekdojo/geekdojo-brain#1047 (Identity 9.6): the network choices in GIVE
// ACCESS and the person drawer's NETWORK, while RADIUS is on and off.

const cleanups: Array<() => Promise<void> | void> = [];
afterEach(async () => {
  while (cleanups.length) await cleanups.pop()?.();
});

const posts = (calls: Call[]) => calls.filter((c) => c.method === 'POST');
const bodyOf = (c: Call) => JSON.parse(c.body ?? '{}') as Record<string, unknown>;
/** Every change a POST carries, batch or single. */
const changes = (c: Call) => {
  const b = bodyOf(c);
  return (b.changes as Array<{ kind: string; spec: unknown }>) ?? [{ kind: b.kind as string, spec: b.spec }];
};
const UNREAD = "RADIUS can't be read right now. Try again.";

async function mount(s: ApiState) {
  const goes: string[] = [];
  const m = await mountWith('/settings/accounts', accountsRoute(s), withRadius(<AccountsScreen go={(n) => goes.push(n)} />, radiusDeps()));
  cleanups.push(m.unmount);
  return { ...m, goes };
}

function dialog(label: string): HTMLElement {
  const d = document.querySelector(`[role="dialog"][aria-label="${label}"]`);
  assert.ok(d, `no dialog ${label}`);
  return d as HTMLElement;
}
const row = (m: Mounted, id: string) => m.container.querySelector(`tr[data-person="${id}"]`) as HTMLElement;
async function openGiveAccess(m: Mounted) {
  await click(button(row(m, MAYA.id), 'GIVE ACCESS…'));
  return dialog(`GIVE ACCESS TO ${MAYA.username}`);
}
async function openDrawer(m: Mounted, username: string) {
  await click(button(m.container, username));
  return dialog(username);
}
const join = (root: ParentNode) => root.querySelector('input[type="checkbox"][aria-label="Join the network"]') as HTMLInputElement | null;
const gearRadios = (root: ParentNode) => Array.from(root.querySelectorAll('input[type="radio"][aria-label^="Gear access"]')) as HTMLInputElement[];
const gear = (root: ParentNode, label: string) => root.querySelector(`input[type="radio"][aria-label="Gear access ${label}"]`) as HTMLInputElement;

const KIM_NET: PersonNetworkView = {
  grants: ['join'],
  passwordSet: true,
  devices: [
    { id: 'c-1', name: 'laptop', platform: 'apple', created: Date.UTC(2026, 11, 1) },
    { id: 'c-2', name: 'phone', platform: 'linux', created: 0 },
  ],
};

describe('TC-1047-01 GIVE ACCESS pre-ticks "Join the network" only while RADIUS is on', () => {
  test('on: join ticked, gear None, set_network last in the one batch; unticked sends none', async () => {
    const m = await mount(apiState({ radius: RADIUS_ON }));
    let d = await openGiveAccess(m);
    assert.equal(join(d)?.checked, true);
    assert.equal(gear(d, 'None').checked, true);
    await click(button(d, 'GIVE ACCESS'));
    const sent = posts(m.calls).filter((c) => c.url.endsWith('/api/accounts/jobs'));
    assert.equal(sent.length, 1);
    const cs = changes(sent[0]);
    assert.deepEqual(cs[cs.length - 1], { kind: 'accounts.set_network', spec: { accountId: MAYA.id, grants: ['join'] } });
    await m.unmount();
    cleanups.pop();
    const m2 = await mount(apiState({ radius: RADIUS_ON }));
    d = await openGiveAccess(m2);
    await click(join(d)!);
    await click(button(d, 'GIVE ACCESS'));
    assert.ok(!changes(posts(m2.calls)[0]).some((c) => c.kind === 'accounts.set_network'));
  });
  for (const [name, radius] of [
    ['off', RADIUS_OFF],
    ['unread', () => json(503, { error: UNREAD })],
  ] as const) {
    test(`${name}: no NETWORK block and no set_network`, async () => {
      const m = await mount(apiState({ radius }));
      const d = await openGiveAccess(m);
      assertAbsent(d.querySelector('[data-network-choices]'));
      assert.ok(!(d.textContent ?? '').includes('Join the network'));
      await click(button(d, 'GIVE ACCESS'));
      assert.ok(!changes(posts(m.calls)[0]).some((c) => c.kind === 'accounts.set_network'));
    });
  }
});

describe('TC-1047-02 no gear administrator level and no second-step or code text', () => {
  test('GIVE ACCESS and the drawer: None and Read-only only; Read-only sends join and gear-read', async () => {
    const m = await mount(apiState({ radius: RADIUS_ON, network: { [KIM.id]: KIM_NET } }));
    const d = await openGiveAccess(m);
    const blocks: HTMLElement[] = [d.querySelector('[data-network-choices]') as HTMLElement];
    assert.deepEqual(
      gearRadios(blocks[0]).map((r) => r.getAttribute('aria-label')),
      ['Gear access None', 'Gear access Read-only'],
    );
    await click(gear(d, 'Read-only'));
    await click(button(d, 'GIVE ACCESS'));
    const cs = changes(posts(m.calls)[0]);
    assert.deepEqual(cs[cs.length - 1].spec, { accountId: MAYA.id, grants: ['join', 'gear-read'] });
    await click(button(d, 'CANCEL'));
    const dr = await openDrawer(m, KIM.username);
    const net = dr.querySelector('[data-person-network]') as HTMLElement;
    blocks.push(net);
    assert.deepEqual(gearRadios(net).map((r) => r.getAttribute('aria-label')), ['Gear access None', 'Gear access Read-only']);
    for (const b of blocks) {
      const t = b.textContent ?? '';
      for (const w of [/administrator/i, /two steps/i, /second step/i, /code/i]) assert.ok(!w.test(t), `${w} in ${t}`);
    }
  });
});

describe('TC-1047-23 the drawer NETWORK', () => {
  test('off: no section and no read', async () => {
    const m = await mount(apiState({ radius: RADIUS_OFF, network: { [KIM.id]: KIM_NET } }));
    const dr = await openDrawer(m, KIM.username);
    assertAbsent(dr.querySelector('[data-person-network]'));
    assert.equal(m.calls.filter((c) => c.url.includes('/network')).length, 0);
  });
  test('on: the held grants, SAVE exactly what shows, REVOKE, CLEAR and {next} to go', async () => {
    const next = '/api/auth/signin?action=accounts.set_network';
    const s = apiState({ radius: RADIUS_ON, network: { [KIM.id]: KIM_NET } });
    const m = await mount(s);
    const dr = await openDrawer(m, KIM.username);
    const net = dr.querySelector('[data-person-network]') as HTMLElement;
    assert.equal(join(net)?.checked, true);
    assert.equal(gear(net, 'None').checked, true);
    assert.ok((net.textContent ?? '').includes('laptop') && (net.textContent ?? '').includes('SET'));
    await click(gear(net, 'Read-only'));
    await click(button(net, 'SAVE NETWORK ACCESS'));
    await click(button(net, 'REVOKE laptop'));
    await click(button(net, 'CLEAR'));
    const sent = posts(m.calls).flatMap(changes);
    assert.deepEqual(sent, [
      { kind: 'accounts.set_network', spec: { accountId: KIM.id, grants: ['join', 'gear-read'] } },
      { kind: 'accounts.revoke_device_certificate', spec: { accountId: KIM.id, deviceId: 'c-1' } },
      { kind: 'accounts.clear_network_password', spec: { accountId: KIM.id } },
    ]);
    s.post = () => json(200, { next });
    await click(button(net, 'SAVE NETWORK ACCESS'));
    assert.deepEqual(m.goes, [next]);
  });
  test("a read failure shows the api's sentence and no controls", async () => {
    const said = "Rasputin couldn't read this person's network access. Fixture.";
    const m = await mount(apiState({ radius: RADIUS_ON, network: { [KIM.id]: () => json(503, { error: said }) } }));
    const dr = await openDrawer(m, KIM.username);
    const net = dr.querySelector('[data-person-network]') as HTMLElement;
    assert.ok((net.textContent ?? '').includes(said));
    assert.equal(net.querySelectorAll('button, input').length, 0);
  });
});

describe('TC-1047-24 TC-1054-41 your own drawer', () => {
  // Rewritten by TC-1054-41: an administrator may change their own network
  // access (Bryce, 2026-12-24; geekdojo/geekdojo-brain#1054).
  test('the choices and SAVE, no CLEAR, REVOKE on your own devices, and a {next} answer followed', async () => {
    const s = apiState({ radius: RADIUS_ON, network: { [ME.id]: { ...KIM_NET, grants: ['join', 'gear-read'] } } });
    const m = await mount(s);
    const dr = await openDrawer(m, ME.username);
    const net = dr.querySelector('[data-person-network]') as HTMLElement;
    assert.ok(net.querySelector('[data-network-choices]'), 'no NETWORK choices on your own drawer');
    assert.equal(join(net)?.checked, true);
    assert.equal(gear(net, 'Read-only').checked, true);
    assert.equal(gearRadios(net).length, 2);
    assert.throws(() => button(net, 'CLEAR'));
    assert.ok(!(net.textContent ?? '').includes("You can't change your own network access."));
    await click(gear(net, 'None'));
    await click(button(net, 'SAVE NETWORK ACCESS'));
    await click(button(net, 'REVOKE laptop'));
    assert.deepEqual(posts(m.calls).flatMap(changes), [
      { kind: 'accounts.set_network', spec: { accountId: ME.id, grants: ['join'] } },
      { kind: 'accounts.revoke_device_certificate', spec: { accountId: ME.id, deviceId: 'c-1' } },
    ]);
    const next = '/api/auth/signin?action=accounts.set_network';
    s.post = () => json(200, { next });
    await click(gear(net, 'Read-only'));
    await click(button(net, 'SAVE NETWORK ACCESS'));
    assert.deepEqual(m.goes, [next]);
  });
});

describe('TC-1047-43 (DOM) after the upgrade, RADIUS reads off everywhere', () => {
  test('the switch OFF, the six tabs, and no NETWORK in GIVE ACCESS or the drawer', async () => {
    const s = apiState({ radius: RADIUS_OFF });
    const m = await mountWith(
      '/settings/accounts/policy',
      accountsRoute(s),
      <MeContext.Provider value={ME_ADMIN}>
        <AccountsLayout>
          <PolicyTab
            deps={{
              getPolicy: async () => ({
                secondStep: { requiredForAll: false, personCanRequire: true },
                password: { min: 15, max: 128, notUsername: true, notEmail: true, denyList: true },
                failedSignIns: { freeFailures: 3, minWaitSeconds: 60, maxWaitSeconds: 900, accountHoldAfter: 100 },
                newAccounts: { homeNetworkOnly: true, maxWaiting: 20 },
                sessionSeconds: 7 * 86400,
              }),
            }}
          />
        </AccountsLayout>
      </MeContext.Provider>,
    );
    cleanups.push(m.unmount);
    assert.match(m.container.querySelector('button[aria-label="Enable RADIUS"]')?.textContent ?? '', /OFF/);
    const tabs = Array.from(m.container.querySelectorAll('nav[aria-label="Accounts"] a')).map((a) => a.textContent);
    assert.deepEqual(tabs, ACCOUNTS_TABS.map((t) => t.label));
    await m.unmount();
    cleanups.pop();
    const p = await mount(apiState({ radius: RADIUS_OFF }));
    const d = await openGiveAccess(p);
    assertAbsent(d.querySelector('[data-network-choices]'));
    await click(button(d, 'CANCEL'));
    const dr = await openDrawer(p, KIM.username);
    assertAbsent(dr.querySelector('[data-person-network]'));
  });
});
