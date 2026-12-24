// The DOM must exist before react-dom loads: keep this import first.
import { button, click, json, render, stubFetch, stubWebSocket, type, type Call, type Route } from './dom';
import assert from 'node:assert/strict';
import { assertAbsent } from './dom-assert';
import { afterEach, describe, test } from 'node:test';
import { act } from 'react';
import { AccountScreen } from '../components/profile/AccountScreen';
import { NETWORK_ID, PASSWORD_LOCKOUT, PASSWORD_NOT_ACCOUNT } from '../components/profile/NetworkSection';
import { ProfileScreen } from '../components/profile/ProfileScreen';
import { openMeWS } from '../lib/api';
import { getMe } from '../lib/auth';
import { profileClient } from '../lib/profile';
import { networkClient, type DownloadedFile, type SelfNetworkView } from '../lib/radius';
import { ME_ACCOUNT, ME_PROFILE, pathOf, profileRoute } from './profile-fixtures';

// geekdojo/geekdojo-brain#1047 (Identity 9.6): NETWORK on Profile and on
// "Your account", over the real clients and the stubbed fetch and socket.

const cleanups: Array<() => Promise<void> | void> = [];
afterEach(async () => {
  while (cleanups.length) await cleanups.pop()?.();
});

const NONE: SelfNetworkView = { offer: { password: false, certificates: false }, passwordSet: false, devices: [], files: [] };
const BOTH: SelfNetworkView = {
  offer: { password: true, certificates: true },
  passwordSet: true,
  devices: [{ id: 'c-1', name: 'laptop', platform: 'apple', created: Date.UTC(2026, 11, 1) }],
  files: [],
};

type Host = 'profile' | 'account';
const HOSTS: Host[] = ['profile', 'account'];

/** One host's screen over route, with GET /api/me/network answered by net() at each read. */
async function mount(host: Host, net: () => Response, over: Route = () => undefined) {
  const ws = stubWebSocket();
  cleanups.push(ws.restore);
  const api = stubFetch(
    profileRoute(undefined, undefined, (c) => {
      const o = over(c);
      if (o) return o;
      if (c.method === 'GET' && pathOf(c) === '/api/me/network') return net();
      if (c.method === 'GET' && pathOf(c) === '/api/auth/me') return json(200, ME_ACCOUNT);
      return undefined;
    }),
  );
  cleanups.push(api.restore);
  const goes: string[] = [];
  const saved: DownloadedFile[] = [];
  const network = { client: networkClient, saveFile: (f: DownloadedFile) => void saved.push(f) };
  const go = (n: string) => void goes.push(n);
  const ui =
    host === 'profile' ? (
      <ProfileScreen me={ME_PROFILE} returned={null} deps={{ client: profileClient, go, watch: openMeWS, network }} />
    ) : (
      <AccountScreen returned={null} host="signin.ci.internal" deps={{ client: profileClient, getMe, go, watch: openMeWS, network }} />
    );
  const r = await render(ui);
  cleanups.push(r.unmount);
  const sec = () => (r.container.querySelector(`#${NETWORK_ID}`)?.closest('section') ?? null) as HTMLElement | null;
  return { r, api, ws, goes, saved, sec };
}

/** Whether root holds a match: a boolean, so a failure never prints a node. */
const has = (root: ParentNode | null, sel: string) => Boolean(root?.querySelector(sel));
const posts = (calls: Call[]) => calls.filter((c) => c.method !== 'GET');
const view = (v: SelfNetworkView) => () => json(200, v);

describe('TC-1047-35 NETWORK shows what the api offers, at both hosts', () => {
  for (const host of HOSTS) {
    test(`${host}: none, password only, certificates only, both, and a failed read`, async () => {
      for (const [offer, pw, certs] of [
        [{ password: false, certificates: false }, false, false],
        [{ password: true, certificates: false }, true, false],
        [{ password: false, certificates: true }, false, true],
        [{ password: true, certificates: true }, true, true],
      ] as const) {
        const m = await mount(host, view({ ...NONE, offer }));
        const s = m.sec();
        assert.equal(!!s, pw || certs, JSON.stringify(offer));
        assert.equal(has(s, '[data-network-password]'), pw);
        assert.equal(has(s, '[data-network-certificates]'), certs);
        while (cleanups.length) await cleanups.pop()?.();
      }
      const m = await mount(host, () => json(503, { error: 'Fixture: unread.' }));
      assertAbsent(m.sec());
      assert.ok(!(m.r.container.textContent ?? '').includes('NETWORK PASSWORD'));
      assert.equal(posts(m.api.calls).filter((c) => pathOf(c).startsWith('/api/me/network')).length, 0);
    });
  }
});

describe('TC-1047-36 TC-1054-42 NETWORK PASSWORD', () => {
  for (const host of HOSTS) {
    test(`${host}: SET from the api, the field empty when sent, {next} to go, and the api's refusals verbatim`, async () => {
      const next = '/api/auth/signin?action=accounts.set_network_password';
      let answer: () => Response = () => json(200, { next });
      let fieldAtSend: string | null = null;
      const m = await mount(host, view(BOTH), (c) => {
        if (c.method === 'POST' && pathOf(c) === '/api/me/network/password') {
          fieldAtSend = (document.querySelector('input[aria-label="Network password"]') as HTMLInputElement).value;
          return answer();
        }
        return undefined;
      });
      const s = m.sec()!;
      assert.ok((s.querySelector('[data-network-password]')?.textContent ?? '').includes('SET'));
      assert.ok((s.textContent ?? '').includes(PASSWORD_LOCKOUT));
      assert.equal(PASSWORD_LOCKOUT, 'After 100 wrong tries in a row this password is turned off. Set a new one to turn it back on.');
      // TC-1054-42: the reuse warning, word for word, after SET and before
      // the field, so it is read before the button (Bryce, 2026-12-24).
      assert.equal(PASSWORD_NOT_ACCOUNT, "Network gear sees this password when you sign in to it, so don't use your Rasputin account password here.");
      const part = s.querySelector('[data-network-password]')!;
      const order = Array.from(part.querySelectorAll('*'));
      const at = (el: Element | undefined) => (el ? order.indexOf(el) : -1);
      const setLine = order.find((e) => e.tagName === 'P' && e.textContent === 'SET');
      const warning = order.find((e) => e.children.length === 0 && e.textContent === PASSWORD_NOT_ACCOUNT);
      const input = part.querySelector('input[aria-label="Network password"]') ?? undefined;
      assert.ok(at(setLine) >= 0 && at(warning) > at(setLine) && at(input) > at(warning), `SET ${at(setLine)}, warning ${at(warning)}, field ${at(input)}`);
      const field = () => s.querySelector('input[aria-label="Network password"]') as HTMLInputElement;
      // No length check runs in the browser: ten characters are sent.
      await type(field(), 'tenchars10');
      await click(button(s.querySelector('[data-network-password]')!, 'CHANGE'));
      const sent = posts(m.api.calls).filter((c) => pathOf(c) === '/api/me/network/password');
      assert.equal(sent.length, 1);
      assert.deepEqual(JSON.parse(sent[0].body ?? '{}'), { password: 'tenchars10' });
      assert.equal(fieldAtSend, '', 'the field held the password when the request was made');
      assert.ok(!document.body.innerHTML.includes('tenchars10'), 'the password is in the DOM');
      assert.deepEqual(m.goes, [next]);
      for (const said of [
        'A network password must be at least 15 characters.',
        'This network password is too long for network gear. Use at most 64 characters, or fewer if it has accented letters or symbols.',
      ]) {
        answer = () => json(400, { error: said, code: 'invalid_request' });
        await type(field(), 'whatever-typed');
        await click(button(s.querySelector('[data-network-password]')!, 'CHANGE'));
        assert.ok((s.textContent ?? '').includes(said), said);
      }
    });
  }
  test('NOT SET while none is held', async () => {
    const m = await mount('profile', view({ ...BOTH, passwordSet: false }));
    assert.ok((m.sec()!.querySelector('[data-network-password]')?.textContent ?? '').includes('NOT SET'));
  });
});

describe('TC-1047-37 WI-FI CERTIFICATES', () => {
  for (const host of HOSTS) {
    test(`${host}: listed by name and date with REVOKE; ADD offers Apple, Windows and Linux`, async () => {
      const next = '/api/auth/signin?action=accounts.issue_device_certificate';
      const m = await mount(host, view(BOTH), (c) =>
        c.method !== 'GET' && pathOf(c).startsWith('/api/me/network/certificates') ? json(200, { next }) : undefined,
      );
      const s = m.sec()!.querySelector('[data-network-certificates]') as HTMLElement;
      const row = s.querySelector('[data-network-device="c-1"]')?.textContent ?? '';
      assert.ok(row.includes('laptop') && row.includes('2026-12-01'), row);
      await click(button(s, 'REVOKE laptop'));
      assert.deepEqual(
        posts(m.api.calls).map((c) => [c.method, pathOf(c)]),
        [['DELETE', '/api/me/network/certificates/c-1']],
      );
      const options = Array.from(s.querySelectorAll('select[aria-label="Platform"] option')).map((o) => o.textContent);
      assert.deepEqual(options, ['Apple', 'Windows', 'Linux']);
      const imp = s.querySelector('input[aria-label="Import password"]') as HTMLInputElement;
      assert.equal(imp.type, 'password');
      const sel = s.querySelector('select[aria-label="Platform"]') as HTMLSelectElement;
      await act(async () => {
        sel.value = 'windows';
        sel.dispatchEvent(new Event('change', { bubbles: true }));
      });
      await type(s.querySelector('input[aria-label="Device name"]') as HTMLInputElement, 'desk pc');
      await type(imp, 'import-pass-1');
      await click(button(s, 'ADD'));
      const add = posts(m.api.calls).filter((c) => c.method === 'POST' && pathOf(c) === '/api/me/network/certificates');
      assert.equal(add.length, 1);
      assert.deepEqual(JSON.parse(add[0].body ?? '{}'), { platform: 'windows', name: 'desk pc', importPassword: 'import-pass-1' });
      assert.deepEqual(m.goes, [next, next]);
      assert.equal((s.querySelector('input[aria-label="Import password"]') as HTMLInputElement).value, '');
    });
  }
});

describe('TC-1047-38 a new credential downloads once', () => {
  test('DOWNLOAD posts, saveFile gets the blob and name, the re-read drops it; a 404 shows its sentence', async () => {
    let files = ['job-1'];
    let dl: () => Response = () =>
      new Response('PROFILE', { status: 200, headers: { 'Content-Disposition': 'attachment; filename="laptop.mobileconfig"' } });
    const m = await mount('profile', () => json(200, { ...BOTH, files }), (c) =>
      c.method === 'POST' && pathOf(c) === '/api/me/network/certificates/job-1/download' ? dl() : undefined,
    );
    const s = () => m.sec()!;
    files = [];
    await click(button(s(), 'DOWNLOAD'));
    assert.equal(posts(m.api.calls).filter((c) => pathOf(c) === '/api/me/network/certificates/job-1/download').length, 1);
    assert.equal(m.saved.length, 1);
    assert.equal(m.saved[0].fileName, 'laptop.mobileconfig');
    assert.equal(await m.saved[0].blob.text(), 'PROFILE');
    assert.throws(() => button(s(), 'DOWNLOAD'), 'the button is still there');
    // A 404: the api's sentence.
    files = ['job-1'];
    const said = 'That file has already been downloaded.';
    dl = () => json(404, { error: said, code: 'not_found' });
    await m.ws.on('/ws/me')[0].message({ type: 'me.changed' });
    await click(button(s(), 'DOWNLOAD'));
    assert.ok((s().textContent ?? '').includes(said));
  });
});

describe('TC-1047-39 one /ws/me socket feeds NETWORK', () => {
  for (const host of HOSTS) {
    test(`${host}: one socket; a frame re-reads the profile, then NETWORK once`, async () => {
      const m = await mount(host, view(BOTH));
      assert.equal(m.ws.on('/ws/me').length, 1);
      assert.equal(m.ws.sockets.length, 1);
      const start = m.api.calls.length;
      await m.ws.on('/ws/me')[0].message({ type: 'me.changed' });
      const after = m.api.calls.slice(start).map(pathOf).filter((p) => p !== '/api/auth/me');
      assert.deepEqual(after, ['/api/me', '/api/me/credentials', '/api/me/network', '/api/me/devices']);
    });
  }
});
