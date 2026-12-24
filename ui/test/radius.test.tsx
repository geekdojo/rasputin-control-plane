// The DOM must exist before react-dom loads: keep this import first.
import { button, click, json, settle, type, type Call } from './dom';
import assert from 'node:assert/strict';
import { assertAbsent } from './dom-assert';
import { readdirSync, readFileSync, statSync } from 'node:fs';
import path from 'node:path';
import { afterEach, describe, test } from 'node:test';
import AccountsLayout from '../app/(authed)/settings/accounts/layout';
import AccountsRadiusPage from '../app/(authed)/settings/accounts/radius/page';
import { PolicyTab } from '../components/accounts/PolicyTab';
import { RADIUS_DOCS_HREF } from '../components/accounts/RadiusToggle';
import { KEEP_ADMIN_LOGIN, RADIUS_OFF as RADIUS_OFF_LINE, RadiusTab, type RadiusTabDeps } from '../components/accounts/RadiusTab';
import { MOVED_NOTE, type RadiusDevicesDeps } from '../components/accounts/RadiusDevices';
import { ACCOUNTS_TABS } from '../components/accounts/routes';
import { addDevice, editDevice, generateSharedSecret, REVOKE_AFTER_MS, saveFile, type RadiusDevice, type RadiusView } from '../lib/radius';
import { taskHref } from '../lib/task-focus';
import type { SignInPolicy } from '../lib/accounts-defs';
import type { DeploymentMode } from '../lib/types';
import { DrivenSocket, endedJob, mountWith, radiusDeps, RADIUS_OFF, RADIUS_ON, withRadius } from './accounts-harness';
import { UI_ROOT } from './forbidden-list';
import { MeContext } from '../lib/me-context';
import { ME_ADMIN } from './me-fixtures';

// geekdojo/geekdojo-brain#1047 (Identity 9.6, RADIUS in the UI): Enable
// RADIUS on SIGN-IN POLICY, the RADIUS tab and its page. Every render and
// click goes through test/dom.ts, which runs the forbidden-words DOM scan
// (TC-1047-42).

const cleanups: Array<() => Promise<void> | void> = [];
afterEach(async () => {
  while (cleanups.length) await cleanups.pop()?.();
});

const POLICY: SignInPolicy = {
  secondStep: { requiredForAll: false, personCanRequire: true },
  password: { min: 15, max: 128, notUsername: true, notEmail: true, denyList: true },
  failedSignIns: { freeFailures: 3, minWaitSeconds: 60, maxWaitSeconds: 900, accountHoldAfter: 100 },
  newAccounts: { homeNetworkOnly: true, maxWaiting: 20 },
  sessionSeconds: 7 * 86400,
};

const UNREAD = "RADIUS can't be read right now. Try again.";
const unread = () => json(503, { error: UNREAD, code: 'identity_not_ready' });

const posts = (calls: Call[]) => calls.filter((c) => c.method === 'POST');
const jobPosts = (calls: Call[]) => calls.filter((c) => c.method === 'POST' && new URL(c.url, 'http://x').pathname === '/api/jobs');
const bodyOf = (c: Call) => JSON.parse(c.body ?? '{}') as { kind?: string; spec?: Record<string, unknown> } & Record<string, unknown>;
const text = () => document.body.textContent ?? '';
const toggle = (root: ParentNode) => root.querySelector('button[aria-label="Enable RADIUS"]') as HTMLButtonElement | null;

const SWITCH: RadiusDevice = {
  id: 'dev-1',
  name: 'core switch',
  address: '192.168.1.20',
  uses: { gear: true, access: false },
  transport: 'udp',
  profile: { 'gear-read': [{ name: 'Cisco-AVPair', value: 'shell:priv-lvl=1' }] },
  disconnectPort: 3799,
  moved: false,
};
const AP: RadiusDevice = { ...SWITCH, id: 'dev-2', name: 'office ap', address: '192.168.1.30', uses: { gear: false, access: true }, profile: {}, moved: true };

/** A route over a mutable RADIUS view, recording job posts as ending succeeded unless failed names a kind. */
function radiusRoute(state: { view: RadiusView | (() => Response); failKind?: string; mode?: DeploymentMode | 'refuse'; device?: () => Response }) {
  let n = 0;
  const kinds: Record<string, string> = {};
  return (c: Call): Response | undefined => {
    const p = new URL(c.url, 'http://x').pathname;
    if (c.method === 'GET' && p === '/api/radius') return typeof state.view === 'function' ? state.view() : json(200, state.view);
    if (c.method === 'GET' && p === '/api/setup/state') {
      return state.mode === 'refuse' ? json(503, { error: 'no' }) : json(200, { mode: state.mode ?? '', steps: [], completed: true });
    }
    if (c.method === 'POST' && p === '/api/jobs') {
      const id = `j${++n}`;
      kinds[id] = bodyOf(c).kind ?? '';
      return json(202, endedJob(id, 'pending' as never));
    }
    const job = /^\/api\/jobs\/([^/]+)$/.exec(p);
    if (c.method === 'GET' && job) {
      const failed = kinds[job[1]] === state.failKind;
      return json(200, endedJob(job[1], failed ? 'failed' : 'succeeded', failed ? 'Fixture: the job stopped.' : undefined));
    }
    if (c.method === 'POST' && p.startsWith('/api/radius/devices')) return state.device?.() ?? json(202, { job: 'jd' });
    return undefined;
  };
}

/** The RADIUS tab under a provider whose jobs end as the route says. */
async function mountTab(state: Parameters<typeof radiusRoute>[0], devices?: Partial<RadiusDevicesDeps>) {
  const route = radiusRoute(state);
  const tabDeps: RadiusTabDeps = {
    getSetupState: async () => {
      const r = await fetch('/api/setup/state');
      if (!r.ok) throw new Error('refused');
      return (await r.json()) as { mode: DeploymentMode };
    },
    devices: { copy: async () => {}, addDevice, editDevice, ...devices },
  };
  const awaitJob = async (id: string) => (await (await fetch(`/api/jobs/${id}`)).json()) as ReturnType<typeof endedJob>;
  const m = await mountWith('/settings/accounts/radius', route, withRadius(<RadiusTab deps={tabDeps} />, radiusDeps({ awaitJob })));
  cleanups.push(m.unmount);
  return m;
}

describe('TC-1047-04 Enable RADIUS: off by default, no warning on enable, the docs link beside it', () => {
  test('one OFF switch, the docs link in its block, and one radius.enable with no dialog', async () => {
    const m = await mountWith('/settings/accounts/policy', radiusRoute({ view: RADIUS_OFF }), withRadius(<PolicyTab deps={{ getPolicy: async () => POLICY }} />));
    cleanups.push(m.unmount);
    const block = m.container.querySelector('[data-radius]') as HTMLElement;
    const sw = toggle(m.container);
    assert.ok(sw && block.contains(sw));
    assert.equal(m.container.querySelectorAll('button[aria-label="Enable RADIUS"]').length, 1);
    assert.match(sw.textContent ?? '', /OFF/);
    const link = block.querySelector(`a[href="${RADIUS_DOCS_HREF}"]`);
    assert.ok(link, 'no docs link in the RADIUS block');
    assert.equal(RADIUS_DOCS_HREF, 'https://rasputin.geekdojo.com/docs/what-radius-exposes-on-your-network/');
    await click(sw);
    assertAbsent(document.querySelector('[role="dialog"]'), 'enabling asks nothing');
    const sent = jobPosts(m.calls);
    assert.equal(sent.length, 1);
    assert.deepEqual(bodyOf(sent[0]), { kind: 'radius.enable', spec: {} });
    assert.ok(!(sent[0].body ?? '').includes('stateToken'));
  });
});

describe('TC-1047-05 the one warning on disable, from the api', () => {
  test("the api's sentence verbatim; CANCEL sends nothing; CONFIRM sends radius.disable", async () => {
    const m = await mountWith('/settings/accounts/policy', radiusRoute({ view: RADIUS_ON }), withRadius(<PolicyTab deps={{ getPolicy: async () => POLICY }} />));
    cleanups.push(m.unmount);
    await click(toggle(m.container)!);
    const d = document.querySelector('[role="dialog"]') as HTMLElement;
    assert.ok(d, 'no warning');
    assert.ok((d.textContent ?? '').includes(RADIUS_ON.disableWarning!), 'the warning is not the api sentence');
    assert.equal(posts(m.calls).length, 0, 'the warning sent a request');
    await click(button(d, 'CANCEL'));
    assert.equal(posts(m.calls).length, 0, 'CANCEL sent a request');
    assert.match(toggle(m.container)!.textContent ?? '', /ON/);
    await click(toggle(m.container)!);
    await click(button(document.querySelector('[role="dialog"]')!, 'CONFIRM'));
    const sent = jobPosts(m.calls);
    assert.equal(sent.length, 1);
    assert.deepEqual(bodyOf(sent[0]), { kind: 'radius.disable', spec: {} });
  });
});

describe('TC-1047-08 SIGN-IN POLICY when RADIUS cannot be read', () => {
  test("the api's sentence, no switch and no job, and the rules still show", async () => {
    const m = await mountWith('/settings/accounts/policy', radiusRoute({ view: unread }), withRadius(<PolicyTab deps={{ getPolicy: async () => POLICY }} />));
    cleanups.push(m.unmount);
    assert.ok(text().includes(UNREAD));
    assertAbsent(toggle(m.container));
    assert.ok(m.container.querySelector('[data-policy]'), 'no rules');
    for (const b of Array.from(m.container.querySelectorAll('button'))) await click(b);
    assert.equal(jobPosts(m.calls).length, 0);
  });
});

describe('TC-1047-09 the RADIUS tab comes and goes with the state, without a reload', () => {
  test('a job end re-reads; the bar gains RADIUS and loses it; a reconnect re-reads', async () => {
    const state: { view: RadiusView } = { view: RADIUS_OFF };
    const m = await mountWith(
      '/settings/accounts/policy',
      radiusRoute(state),
      <MeContext.Provider value={ME_ADMIN}>
        <AccountsLayout>
          <PolicyTab deps={{ getPolicy: async () => POLICY }} />
        </AccountsLayout>
      </MeContext.Provider>,
    );
    cleanups.push(m.unmount);
    const labels = () => Array.from(m.container.querySelectorAll('nav[aria-label="Accounts"] a')).map((a) => [a.textContent, a.getAttribute('href')]);
    assert.deepEqual(labels(), ACCOUNTS_TABS.map((t) => [t.label, t.href]));
    assert.equal(ACCOUNTS_TABS.length, 7);
    const sockets = () => DrivenSocket.all.filter((s) => s.url.endsWith('/ws/jobs') && !s.closed);
    const end = async (jobId: string) => {
      for (const s of sockets()) s.onmessage?.({ data: JSON.stringify({ type: 'succeeded', jobId, ts: '' }) });
      await settle();
    };
    await click(toggle(m.container)!);
    state.view = RADIUS_ON;
    await end('j1');
    assert.deepEqual(labels(), [...ACCOUNTS_TABS.map((t) => [t.label, t.href]), ['RADIUS', '/settings/accounts/radius']]);
    await click(toggle(m.container)!);
    await click(button(document.querySelector('[role="dialog"]')!, 'CONFIRM'));
    state.view = RADIUS_OFF;
    await end('j2');
    assert.deepEqual(labels(), ACCOUNTS_TABS.map((t) => [t.label, t.href]));
    // A reconnect reads again.
    const before = m.calls.filter((c) => c.url.endsWith('/api/radius')).length;
    for (const s of sockets()) s.onopen?.();
    await settle();
    assert.ok(m.calls.filter((c) => c.url.endsWith('/api/radius')).length > before, 'no re-read on reconnect');
  });
});

describe('TC-1047-10 the RADIUS tab never holds the switch or a way to turn RADIUS off', () => {
  for (const st of ['running', 'not_running', 'starting'] as const) {
    test(`state ${st}: every button clicked, every dialog confirmed`, async () => {
      const m = await mountTab({ view: { ...RADIUS_ON, state: st, detail: 'Fixture detail.', devices: [SWITCH] } });
      for (const b of Array.from(m.container.querySelectorAll('button'))) {
        if (!b.isConnected) continue;
        await click(b);
        const d = document.querySelector('[role="dialog"]');
        if (d) await click(button(d, 'CONFIRM'));
      }
      assertAbsent(document.querySelector('[aria-label="Enable RADIUS"]'));
      for (const c of posts(m.calls)) assert.ok(!/radius\.(enable|disable)"/.test(c.body ?? ''), c.body);
    });
  }
});

describe('TC-1047-11 the RADIUS page while off, and when RADIUS cannot be read', () => {
  test('off: exactly the sentence and nothing else', async () => {
    const m = await mountWith('/settings/accounts/radius', radiusRoute({ view: RADIUS_OFF }), withRadius(<AccountsRadiusPage />));
    cleanups.push(m.unmount);
    assert.equal((m.container.textContent ?? '').trim(), RADIUS_OFF_LINE);
    assert.equal(RADIUS_OFF_LINE, "RADIUS isn't enabled. Turn it on in SIGN-IN POLICY.");
    assert.equal(m.container.querySelectorAll('button, form, input, table').length, 0);
  });
  test("unread: the api's sentence, never 'isn't enabled', and nothing else", async () => {
    const m = await mountWith('/settings/accounts/radius', radiusRoute({ view: unread }), withRadius(<AccountsRadiusPage />));
    cleanups.push(m.unmount);
    const t = m.container.textContent ?? '';
    assert.ok(t.includes(UNREAD));
    assert.ok(!t.includes("isn't enabled"));
    assert.equal(m.container.querySelectorAll('button, form, input, table').length, 0);
  });
});

describe('TC-1047-13 the status strip', () => {
  for (const [st, want] of [
    ['running', 'RUNNING'],
    ['not_running', 'NOT RUNNING'],
    ['starting', 'STARTING'],
  ] as const) {
    test(`${st} reads ${want}`, async () => {
      const detail = 'Fixture: the RADIUS container is stopped.';
      const m = await mountTab({ view: { ...RADIUS_ON, state: st, detail: st === 'not_running' ? detail : undefined } });
      const strip = (m.container.querySelector('[data-radius-strip]')?.textContent ?? '').trim();
      assert.ok(strip.startsWith(want) && (st !== 'running' || !strip.startsWith('NOT')), strip);
      if (st === 'not_running') assert.ok(strip.includes(detail), strip);
    });
  }
});

/** Clicks a COPY button with a stub clipboard and returns what it copied. */
async function copied(b: Element): Promise<string> {
  let got = '';
  const nav = navigator as unknown as { clipboard?: unknown };
  const real = Object.getOwnPropertyDescriptor(nav, 'clipboard');
  Object.defineProperty(nav, 'clipboard', { configurable: true, value: { writeText: async (v: string) => void (got = v) } });
  try {
    await click(b);
  } finally {
    if (real) Object.defineProperty(nav, 'clipboard', real);
    else delete nav.clipboard;
  }
  return got;
}

describe('TC-1047-14 SERVER', () => {
  test('the address and certificate name copy, the ports are the api’s, and the CA links to /mesh-ca.pem', async () => {
    const m = await mountTab({ view: { ...RADIUS_ON, authPort: 11812, accountingPort: 11813 } });
    assert.equal(await copied(button(m.container, 'Copy the address')), '192.0.2.10');
    assert.equal(await copied(button(m.container, 'Copy the certificate name')), 'radius.home1.internal');
    assert.ok(text().includes('UDP 11812') && text().includes('UDP 11813'), 'the ports are not the fixture’s');
    const a = Array.from(m.container.querySelectorAll('a')).find((x) => x.textContent === "DOWNLOAD THIS SYSTEM'S CERTIFICATE");
    assert.equal(a?.getAttribute('href'), '/mesh-ca.pem');
  });
});

describe('TC-1047-15 the address nudge and VLAN line, by mode', () => {
  const NUDGE = 'Your router gives Rasputin this address. Reserve it for Rasputin in your router';
  const VLAN = 'Gear on another VLAN needs your own routing: UDP 1812 and 1813 in to this address, and UDP 3799 out to the gear.';
  test('lan_peer with a MAC: the nudge with the MAC and its COPY, then the VLAN line', async () => {
    const m = await mountTab({ view: { ...RADIUS_ON, controlPlaneMac: '2c:cf:67:00:00:01' }, mode: 'lan_peer' });
    const n = (m.container.querySelector('[data-radius-nudge]')?.textContent ?? '').replace(/\s+/g, ' ');
    assert.ok(n.includes(`${NUDGE} (hardware address 2c:cf:67:00:00:01) COPY.`), n);
    assert.equal(await copied(button(m.container, 'Copy the hardware address')), '2c:cf:67:00:00:01');
    assert.ok(n.includes(VLAN), n);
  });
  test('lan_peer with no MAC: the sentence without it, and the VLAN line', async () => {
    const m = await mountTab({ view: RADIUS_ON, mode: 'lan_peer' });
    const n = (m.container.querySelector('[data-radius-nudge]')?.textContent ?? '').replace(/\s+/g, ' ');
    assert.ok(n.includes(`${NUDGE}.`) && !n.includes('hardware address'), n);
    assertAbsent(m.container.querySelector('button[aria-label="Copy the hardware address"]'));
    assert.ok(n.includes(VLAN));
  });
  for (const mode of ['router', 'sub_segment', '', 'refuse'] as const) {
    test(`mode ${mode || "''"}: the address with COPY and no nudge`, async () => {
      const m = await mountTab({ view: { ...RADIUS_ON, controlPlaneMac: '2c:cf:67:00:00:01' }, mode });
      assert.ok(button(m.container, 'Copy the address'));
      assertAbsent(m.container.querySelector('[data-radius-nudge]'));
      assert.ok(!text().includes(NUDGE) && !text().includes('Gear on another VLAN'));
    });
  }
});

describe('TC-1047-16 DEVICES', () => {
  test('rows with secret SET, MOVED on the moved one only, and REMOVE sending only the deviceId', async () => {
    const m = await mountTab({ view: { ...RADIUS_ON, devices: [SWITCH, AP] } });
    for (const d of [SWITCH, AP]) {
      const row = m.container.querySelector(`[data-radius-device="${d.id}"]`) as HTMLElement;
      const t = row.textContent ?? '';
      assert.ok(t.includes(d.name) && t.includes(d.address) && t.includes('secret SET'), t);
      assert.ok(button(row, `EDIT ${d.name}`) && button(row, `REMOVE ${d.name}`));
      const moved = Boolean(row.querySelector('[data-moved]'));
      assert.equal(moved, d.moved, d.name);
    }
    assert.ok(text().includes(MOVED_NOTE));
    assert.ok(text().includes('Gear sign-in') && text().includes('Wi-Fi and port access'));
    await click(button(m.container, `REMOVE ${AP.name}`));
    const sent = jobPosts(m.calls);
    assert.equal(sent.length, 1);
    assert.deepEqual(bodyOf(sent[0]), { kind: 'radius.device_remove', spec: { deviceId: AP.id } });
  });
});

/** A seeded byte stream: a fixed linear congruential sequence. */
function seeded(seed: number) {
  let x = seed;
  return (n: number) => {
    const out = new Uint8Array(n);
    for (let i = 0; i < n; i++) {
      x = (x * 1103515245 + 12345) & 0x7fffffff;
      out[i] = x & 0xff;
    }
    return out;
  };
}

/** Every attribute value in the document, but each input's value. */
function attributes(): string[] {
  const out: string[] = [];
  for (const el of Array.from(document.body.querySelectorAll('*'))) {
    for (const a of Array.from(el.attributes)) if (!(el.tagName === 'INPUT' && a.name === 'value')) out.push(a.value);
  }
  return out;
}

describe('TC-1047-17 ADD A DEVICE with GENERATE is write-only', () => {
  test('16 letters and digits, copied, shown nowhere, sent once, then emptied', async () => {
    const clip: string[] = [];
    const m = await mountTab({ view: RADIUS_ON }, { rand: seeded(7), copy: async (v) => void clip.push(v) });
    await click(button(m.container, 'ADD A DEVICE'));
    await type(m.container.querySelector('input[aria-label="Device name"]') as HTMLInputElement, 'lab switch');
    await type(m.container.querySelector('input[aria-label="Device address"]') as HTMLInputElement, '192.168.1.40');
    await click(button(m.container, 'GENERATE'));
    const field = m.container.querySelector('input[aria-label="Shared secret"]') as HTMLInputElement;
    assert.equal(field.type, 'password');
    assert.match(field.value, /^[A-Za-z0-9]{16}$/);
    const secret = field.value;
    assert.deepEqual(clip, [secret]);
    assert.ok(!text().includes(secret), 'the secret is in a text node');
    assert.ok(!attributes().some((a) => a.includes(secret)), 'the secret is in an attribute');
    await click(button(m.container, 'ADD'));
    const sent = posts(m.calls).filter((c) => c.url.endsWith('/api/radius/devices'));
    assert.equal(sent.length, 1);
    assert.deepEqual(bodyOf(sent[0]), {
      name: 'lab switch',
      address: '192.168.1.40',
      uses: { gear: true, access: false },
      transport: 'udp',
      secret,
    });
    assert.equal((m.container.querySelector('input[aria-label="Shared secret"]') as HTMLInputElement).value, '');
  });
});

describe('TC-1047-18 generateSharedSecret(rand)', () => {
  test('16 letters and digits, the same for the same bytes, different for different ones', () => {
    const a = generateSharedSecret(seeded(1));
    assert.match(a, /^[A-Za-z0-9]{16}$/);
    assert.equal(generateSharedSecret(seeded(1)), a);
    assert.notEqual(generateSharedSecret(seeded(2)), a);
    // A byte at or over 248 is skipped, so 62 letters and digits are equally likely.
    assert.equal(generateSharedSecret((n) => new Uint8Array(n).fill(255).map((v, i) => (i % 2 ? 0 : v))), 'A'.repeat(16));
  });
  test('crypto.getRandomValues is the default dep only', () => {
    const src = readFileSync(path.join(UI_ROOT, 'lib', 'radius.ts'), 'utf8');
    assert.equal(src.match(/getRandomValues/g)?.length, 1, 'getRandomValues outside the default');
    assert.match(src, /export const cryptoRandomBytes: RandomBytes = \(n\) => crypto\.getRandomValues/);
  });
});

describe('TC-1047-19 a short pasted secret is refused by the server, not the browser', () => {
  test("the request is sent, the api's sentence shows verbatim, the field is emptied", async () => {
    const said = 'A shared secret must be at least 16 characters.';
    const m = await mountTab({ view: RADIUS_ON, device: () => json(400, { error: said, code: 'invalid_request' }) });
    await click(button(m.container, 'ADD A DEVICE'));
    await type(m.container.querySelector('input[aria-label="Device name"]') as HTMLInputElement, 'lab');
    await type(m.container.querySelector('input[aria-label="Device address"]') as HTMLInputElement, '192.168.1.41');
    await type(m.container.querySelector('input[aria-label="Shared secret"]') as HTMLInputElement, 'short12345');
    await click(button(m.container, 'ADD'));
    const sent = posts(m.calls).filter((c) => c.url.endsWith('/api/radius/devices'));
    assert.equal(sent.length, 1);
    assert.equal(bodyOf(sent[0]).secret, 'short12345');
    assert.ok(text().includes(said));
    assert.equal((m.container.querySelector('input[aria-label="Shared secret"]') as HTMLInputElement).value, '');
  });
});

describe('TC-1047-20 EDIT keeps the stored secret', () => {
  test('a name-only save sends no secret and the profile and port back; a typed one is sent', async () => {
    const m = await mountTab({ view: { ...RADIUS_ON, devices: [SWITCH] } });
    await click(button(m.container, `EDIT ${SWITCH.name}`));
    await type(m.container.querySelector('input[aria-label="Device name"]') as HTMLInputElement, 'core switch 2');
    await click(button(m.container, 'SAVE'));
    const edits = () => posts(m.calls).filter((c) => c.url.endsWith(`/api/radius/devices/${SWITCH.id}`));
    assert.equal(edits().length, 1);
    const b = bodyOf(edits()[0]);
    assert.ok(!('secret' in b), 'a secret was sent');
    assert.equal(b.name, 'core switch 2');
    assert.deepEqual(b.profile, SWITCH.profile);
    assert.equal(b.disconnectPort, 3799);
    await type(m.container.querySelector('input[aria-label="Shared secret"]') as HTMLInputElement, 'NewSecretValue1234');
    await click(button(m.container, 'SAVE'));
    assert.equal(bodyOf(edits()[1]).secret, 'NewSecretValue1234');
  });
});

describe('TC-1047-21 password Wi-Fi, Wi-Fi names and the standing lines', () => {
  test('each toggle sends its job with no dialog; the names save; the lines show', async () => {
    for (const on of [false, true]) {
      const m = await mountTab({ view: { ...RADIUS_ON, passwordWifi: on, wifiNames: ['home'] } });
      await click(button(m.container, 'Allow network passwords for Wi-Fi'));
      assertAbsent(document.querySelector('[role="dialog"]'));
      assert.deepEqual(bodyOf(jobPosts(m.calls)[0]), { kind: 'radius.set_password_wifi', spec: { on: !on } });
      if (!on) {
        const names = m.container.querySelector('textarea[aria-label="Wi-Fi names"]') as unknown as HTMLInputElement;
        await type(names, 'home\n guest \n');
        await click(button(m.container, 'SAVE WI-FI NAMES'));
        assert.deepEqual(bodyOf(jobPosts(m.calls)[1]), { kind: 'radius.set_wifi_names', spec: { names: ['home', 'guest'] } });
        const t = text();
        assert.ok(t.includes('GIVE ACCESS') && t.includes('drawer'), 'WHO CAN SIGN IN does not point at GIVE ACCESS and the drawer');
        assert.ok(t.includes(KEEP_ADMIN_LOGIN));
        assert.equal(KEEP_ADMIN_LOGIN, "Keep each device's own admin login: if Rasputin can't answer, that is how you get back in.");
      }
      await m.unmount();
      cleanups.pop();
    }
  });
});

describe('TC-1047-22 a failed RADIUS job is shown, not silent', () => {
  const FAIL = 'Fixture: the job stopped.';
  const tasks = (root: ParentNode, id: string) => Array.from(root.querySelectorAll('a')).some((a) => a.getAttribute('href') === taskHref(id));
  test('SIGN-IN POLICY: a failed radius.enable shows its sentence and Tasks link, and the switch stays OFF', async () => {
    const route = radiusRoute({ view: RADIUS_OFF, failKind: 'radius.enable' });
    const awaitJob = async (id: string) => (await (await fetch(`/api/jobs/${id}`)).json()) as ReturnType<typeof endedJob>;
    const m = await mountWith('/settings/accounts/policy', route, withRadius(<PolicyTab deps={{ getPolicy: async () => POLICY }} />, radiusDeps({ awaitJob })));
    cleanups.push(m.unmount);
    await click(toggle(m.container)!);
    assert.ok(text().includes(FAIL));
    assert.ok(tasks(m.container, 'j1'), 'no Tasks link');
    assert.match(toggle(m.container)!.textContent ?? '', /OFF/);
  });
  for (const [kind, press] of [
    ['radius.set_password_wifi', 'Allow network passwords for Wi-Fi'],
    ['radius.device_remove', `REMOVE ${SWITCH.name}`],
  ] as const) {
    test(`the RADIUS tab: a failed ${kind}`, async () => {
      const m = await mountTab({ view: { ...RADIUS_ON, devices: [SWITCH] }, failKind: kind });
      await click(button(m.container, press));
      assert.ok(text().includes(FAIL));
      assert.ok(tasks(m.container, 'j1'), 'no Tasks link');
    });
  }
});

describe('TC-1047-03 (DOM) a device row shows secret SET and never a secret', () => {
  test('S appears in no text and no attribute', async () => {
    const S = 'StoredSecret-0123456789';
    // The api never sends S; a view carrying it in an unknown field would still not be drawn.
    const view = { ...RADIUS_ON, devices: [{ ...SWITCH, regSecret: S } as RadiusDevice] };
    const m = await mountTab({ view });
    assert.ok(text().includes('secret SET'));
    assert.ok(!text().includes(S) && !attributes().some((a) => a.includes(S)));
    void m;
  });
});

describe('TC-1047-38 (part) saveFile revokes its object URL', () => {
  // F-1047-19: the URL outlives the click, so a browser that starts the save
  // late still reads the one-time file; it is revoked by a later task.
  test('the blob is saved under its name, and the URL is revoked by a later task, not during the click', () => {
    const made: string[] = [];
    const revoked: string[] = [];
    const U = URL as unknown as { createObjectURL: (b: Blob) => string; revokeObjectURL: (u: string) => void };
    const real = { c: U.createObjectURL, r: U.revokeObjectURL };
    U.createObjectURL = () => {
      made.push('blob:fixture');
      return 'blob:fixture';
    };
    U.revokeObjectURL = (u) => void revoked.push(u);
    const clicked: string[] = [];
    const realClick = HTMLAnchorElement.prototype.click;
    HTMLAnchorElement.prototype.click = function (this: HTMLAnchorElement) {
      clicked.push(this.download);
    };
    const later: { fn: () => void; ms: number }[] = [];
    const realTimeout = globalThis.setTimeout;
    globalThis.setTimeout = ((fn: () => void, ms: number) => {
      later.push({ fn, ms });
      return 0;
    }) as unknown as typeof setTimeout;
    try {
      saveFile({ blob: new Blob(['x']), fileName: 'laptop.mobileconfig' });
      assert.deepEqual(clicked, ['laptop.mobileconfig']);
      assert.deepEqual(revoked, [], 'the URL is still live when saveFile returns');
      assert.equal(later.length, 1);
      assert.equal(later[0].ms, REVOKE_AFTER_MS);
      assert.ok(REVOKE_AFTER_MS > 0);
      later[0].fn();
    } finally {
      globalThis.setTimeout = realTimeout;
      U.createObjectURL = real.c;
      U.revokeObjectURL = real.r;
      HTMLAnchorElement.prototype.click = realClick;
    }
    assert.deepEqual(revoked, made);
  });
});

describe('TC-1047-42 no new string reads "network sign-in"', () => {
  test('the RADIUS sources', () => {
    const files: string[] = [];
    const walk = (d: string) => {
      for (const f of readdirSync(d)) {
        const p = path.join(d, f);
        if (statSync(p).isDirectory()) walk(p);
        else if (/\.(tsx?|ts)$/.test(f)) files.push(p);
      }
    };
    walk(path.join(UI_ROOT, 'components', 'accounts'));
    walk(path.join(UI_ROOT, 'components', 'profile'));
    files.push(path.join(UI_ROOT, 'lib', 'radius.ts'));
    for (const f of files) assert.ok(!/network sign-in/i.test(readFileSync(f, 'utf8')), f);
  });
});
