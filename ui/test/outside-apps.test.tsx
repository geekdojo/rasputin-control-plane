// The DOM must exist before react-dom loads: keep this import first.
import { assertNoForbiddenWords, button, click, json, type, type Call } from './dom';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { afterEach, describe, test } from 'node:test';
import AccountsAppsPage from '../app/(authed)/settings/accounts/apps/page';
import {
  ADDRESS_EXEMPTION_FILE,
  APPS_UNREAD,
  AppsTab,
  DEFAULT_APPS_DEPS,
  REIMPORT_LINE,
  UNREADABLE_ROW,
  removeQuestion,
  type AppsTabDeps,
} from '../components/accounts/AppsTab';
import { WHAT_IS_IT } from '../components/accounts/OutsideAppDialog';
import type { IdentityClients, OutsideApp } from '../lib/outside-apps';
import { mountWith } from './accounts-harness';
import { assertAbsent } from './dom-assert';
import { UI_ROOT } from './forbidden-list';

// geekdojo/geekdojo-brain#1032 (Identity 7.8): Accounts → APPS and the
// outside-app dialog. Every render and click goes through test/dom.ts, which
// runs the forbidden-words DOM scan.

const cleanups: Array<() => Promise<void> | void> = [];
afterEach(async () => {
  while (cleanups.length) await cleanups.pop()?.();
});

const SERVER: OutsideApp = {
  id: 'ext-1',
  clientId: 'ext-1',
  name: 'Proxmox',
  kind: 'server',
  protocol: 'oidc',
  shape: 'role',
  state: 'ready',
  secretSet: false,
  settings: { name: 'Proxmox', client: 'public', redirectUris: ['https://pve.example/'] },
};
const DEVICE: OutsideApp = {
  id: 'ext-2',
  clientId: 'https://fw.example/saml',
  name: 'Firewall',
  kind: 'device',
  protocol: 'saml',
  shape: 'role',
  state: 'ready',
  secretSet: false,
  settings: { name: 'Firewall', entityId: 'https://fw.example/saml', acs: ['https://fw.example/acs'] },
};
const BAD: OutsideApp = { id: 'ext-3', clientId: 'https://bad.example/saml', name: 'Old proxy', secretSet: false, unreadable: true };

const VIEW: IdentityClients = {
  addresses: {
    issuer: 'https://sso.ci.example/realms/rasputin',
    discovery: 'https://sso.ci.example/realms/rasputin/.well-known/openid-configuration',
    samlMetadata: 'https://sso.ci.example/realms/rasputin/protocol/saml/descriptor',
    samlSignIn: 'https://sso.ci.example/realms/rasputin/protocol/saml',
  },
  certificate: '/mesh-ca.pem',
  signingCertificate: '/api/identity/signing-key/certificate',
  requirement: 'Fixture requirement sentence from the api.',
  notes: ['Fixture note from the api.'],
  catalog: [{ name: 'Immich' }],
  outside: [SERVER, DEVICE],
  reimport: [],
};

const GENERATED = 'AAAAAAAAAAAAAAAA';

/** A route over a mutable view, answering every write with 202 unless refuse says otherwise. */
function route(state: { view: IdentityClients | (() => Response); write?: (c: Call) => Response | undefined }) {
  return (c: Call): Response | undefined => {
    const p = new URL(c.url, 'http://x').pathname;
    if (c.method === 'GET' && p === '/api/identity/clients') return typeof state.view === 'function' ? state.view() : json(200, state.view);
    if (p.startsWith('/api/identity/')) return state.write?.(c) ?? json(202, { job: 'j1' });
    return undefined;
  };
}

async function mount(state: Parameters<typeof route>[0], copied: string[] = []) {
  const deps: AppsTabDeps = {
    ...DEFAULT_APPS_DEPS,
    dialog: {
      ...DEFAULT_APPS_DEPS.dialog,
      // Every byte 0: the generated secret is all 'A'.
      rand: (n) => new Uint8Array(n),
      copy: async (v) => {
        copied.push(v);
      },
    },
  };
  const m = await mountWith('/settings/accounts/apps', route(state), <AppsTab deps={deps} />);
  cleanups.push(m.unmount);
  return m;
}

const dialog = () => document.querySelector('[data-outside-dialog]') as HTMLElement | null;
const input = (root: ParentNode, label: string) => root.querySelector(`[aria-label="${label}"]`) as HTMLInputElement;
const writes = (calls: Call[]) => calls.filter((c) => c.method !== 'GET');
const confirmBox = () => document.querySelector('[role="dialog"][aria-label="CONFIRM"]') as HTMLElement | null;

/** A copy of the mounted page with edit applied, for the scan to read. */
function pageWith(container: HTMLElement, edit: (page: HTMLElement) => void): HTMLElement {
  const page = container.cloneNode(true) as HTMLElement;
  edit(page);
  return page;
}

describe('TC-1032-26 copy buttons, and the secret is never shown', () => {
  test('each address and each client id has a CopyButton', async () => {
    const m = await mount({ view: VIEW });
    for (const label of ['ISSUER', 'DISCOVERY', 'SAML METADATA', 'SAML SIGN-IN']) {
      const row = m.container.querySelector(`[data-address="${label}"]`) as HTMLElement;
      assert.ok(row, `no ${label} row`);
      assert.ok(row.textContent?.includes(VIEW.addresses[{ ISSUER: 'issuer', DISCOVERY: 'discovery', 'SAML METADATA': 'samlMetadata', 'SAML SIGN-IN': 'samlSignIn' }[label] as keyof IdentityClients['addresses']]));
      assert.ok(row.querySelector(`button[aria-label="Copy ${label}"]`), `${label} has no copy button`);
    }
    for (const o of [SERVER, DEVICE]) {
      const row = m.container.querySelector(`[data-outside="${o.id}"]`) as HTMLElement;
      assert.ok(row.textContent?.includes(o.clientId));
      assert.ok(row.querySelector(`button[aria-label="Copy the id of ${o.name}"]`), `${o.name} has no copy button`);
    }
  });

  test('GENERATE AND COPY fills a masked field and copies; after save the value is nowhere and the field reads SET', async () => {
    const copied: string[] = [];
    const m = await mount({ view: VIEW }, copied);
    await click(button(m.container, 'ADD AN OUTSIDE APP'));
    const d = dialog()!;
    await click(input(d, 'A server or app'));
    await type(input(d, 'Name'), 'Grafana');
    await click(input(d, 'A client secret'));
    await type(input(d, 'Return addresses') as unknown as HTMLInputElement, 'https://grafana.example/login/generic_oauth');
    const field = input(d, 'Client secret');
    assert.equal(field.type, 'password');
    await click(button(d, 'GENERATE AND COPY'));
    assert.equal(field.value, GENERATED);
    assert.deepEqual(copied, [GENERATED]);
    assert.ok(!(document.body.textContent ?? '').includes(GENERATED));
    await click(button(d, 'ADD'));
    const sent = writes(m.calls);
    assert.equal(sent.length, 1);
    assert.equal(new URL(sent[0].url, 'http://x').pathname, '/api/identity/clients');
    const body = JSON.parse(sent[0].body ?? '{}') as Record<string, unknown>;
    assert.equal(body.secret, GENERATED);
    assert.equal(body.client, 'secret');
    assert.equal(input(dialog()!, 'Client secret').value, '', 'the field still holds the secret after save');
    assert.ok(!(document.body.textContent ?? '').includes(GENERATED), 'the secret is shown after save');
    assert.equal(dialog()!.querySelector('[data-secret-set]')?.textContent, 'SET');
  });
});

describe('TC-1032-26 the scan leg: only /realms/rasputin inside the four address values is exempt', () => {
  test('the page passes, and realm anywhere else on that same page fails', async () => {
    const m = await mount({ view: VIEW });
    const marked = Array.from(m.container.querySelectorAll('[data-exempt-file]'));
    assert.equal(marked.length, 4, 'exactly the four address values are marked');
    for (const el of marked) {
      assert.equal(el.getAttribute('data-exempt-file'), ADDRESS_EXEMPTION_FILE);
      assert.ok(el.closest('[data-address]'), 'a marked element outside the address rows');
    }
    assert.doesNotThrow(() => assertNoForbiddenWords(m.container));
    const fails: Record<string, (page: HTMLElement) => void> = {
      'an address label': (p) => {
        p.querySelector('[data-address="ISSUER"] span')!.textContent = 'REALM ISSUER';
      },
      "the api's requirement sentence": (p) => {
        const hint = Array.from(p.querySelectorAll('*')).find((e) => e.textContent === VIEW.requirement)!;
        hint.textContent = 'Your realm must be reachable.';
      },
      "an app's name in the list": (p) => {
        p.querySelector('[data-outside="ext-1"] td')!.textContent = 'realm proxy';
      },
      'another path inside an address value': (p) => {
        p.querySelector('[data-address="ISSUER"] [data-exempt-file]')!.textContent = 'https://sso.ci.example/realms/other';
      },
      'the exact path outside an address value': (p) => {
        const span = document.createElement('span');
        span.textContent = 'https://sso.ci.example/realms/rasputin';
        p.querySelector('[data-outside-apps]')!.appendChild(span);
      },
      "an address value's attribute": (p) => {
        p.querySelector('[data-address="ISSUER"] [data-exempt-file]')!.setAttribute('title', 'https://sso.ci.example/realms/rasputin');
      },
    };
    for (const [where, edit] of Object.entries(fails)) {
      assert.throws(() => assertNoForbiddenWords(pageWith(m.container, edit)), /forbidden: realm/, where);
    }
  });
});

describe('TC-1032-27 downloads, the re-import list, an unreadable row and the mode sentence', () => {
  const reimport = [
    { clientId: 'https://fw.example/saml', name: 'Firewall' },
    { clientId: 'https://ap.example/saml', name: 'Access point' },
  ];

  test('the certificate links, the api strings verbatim, and I UPDATED THIS DEVICE', async () => {
    const m = await mount({ view: { ...VIEW, outside: [SERVER, BAD], reimport } });
    const addresses = m.container.querySelector('[data-signin-addresses]') as HTMLElement;
    const link = (root: ParentNode, words: string) =>
      Array.from(root.querySelectorAll('a')).find((a) => (a.textContent ?? '').trim() === words) as HTMLAnchorElement | undefined;
    assert.equal(link(addresses, "DOWNLOAD THIS SYSTEM'S CERTIFICATE")?.getAttribute('href'), VIEW.certificate);
    assert.equal(link(addresses, 'DOWNLOAD THE SIGNING CERTIFICATE')?.getAttribute('href'), VIEW.signingCertificate);
    assert.ok(addresses.textContent?.includes(VIEW.requirement));
    assert.ok(addresses.textContent?.includes(VIEW.notes[0]));

    const list = m.container.querySelector('[data-reimport-list]') as HTMLElement;
    assert.ok(list.textContent?.includes(REIMPORT_LINE));
    assert.equal(REIMPORT_LINE, 'Import the signing certificate into each device below.');
    assert.equal(link(list, 'DOWNLOAD THE SIGNING CERTIFICATE')?.getAttribute('href'), VIEW.signingCertificate);
    assert.equal(list.querySelectorAll('[data-reimport]').length, 2);
    await click(button(list, 'I UPDATED Firewall'));
    const sent = writes(m.calls);
    assert.equal(sent.length, 1);
    assert.equal(sent[0].method, 'POST');
    assert.equal(new URL(sent[0].url, 'http://x').pathname, '/api/identity/signing-key/reimported');
    assert.deepEqual(JSON.parse(sent[0].body ?? '{}'), { clientId: 'https://fw.example/saml' });
    const left = Array.from(m.container.querySelectorAll('[data-reimport]')).map((e) => e.getAttribute('data-reimport'));
    assert.deepEqual(left, ['https://ap.example/saml']);

    const bad = m.container.querySelector('[data-outside="ext-3"]') as HTMLElement;
    assert.ok(bad.textContent?.includes(UNREADABLE_ROW));
    assert.equal(UNREADABLE_ROW, "Rasputin can't read this app's settings, so it can't sign people in. Remove it and add it again.");
    assert.ok(button(bad, 'REMOVE Old proxy'));
    assertAbsent(bad.querySelector('button[aria-label="EDIT Old proxy"]'), 'an unreadable row can be edited');
    await click(button(bad, 'REMOVE Old proxy'));
    await click(button(confirmBox()!, 'REMOVE'));
    const removed = writes(m.calls).at(-1)!;
    assert.equal(removed.method, 'DELETE');
    assert.equal(new URL(removed.url, 'http://x').pathname, '/api/identity/clients/ext-3');
  });

  test('the UI holds no mode or note text of its own', () => {
    for (const f of ['components/accounts/AppsTab.tsx', 'components/accounts/OutsideAppDialog.tsx', 'lib/outside-apps.ts']) {
      const src = readFileSync(path.join(UI_ROOT, f), 'utf8');
      for (const w of ["trust this system's certificate", 'Unraid', 'network mode', 'protected segment', 'router setting']) {
        assert.ok(!src.includes(w), `${f} holds the mode text ${w}`);
      }
    }
  });

  test("a 503 identity_not_ready shows the api's sentence verbatim", async () => {
    const sentence = "The sign-in service isn't ready, so outside apps and devices can't be read or changed. Try again.";
    const m = await mount({ view: () => json(503, { error: sentence, code: 'identity_not_ready', cause: 'unwired' }) });
    assert.ok(m.text().includes(sentence));
    assert.ok(!m.text().includes(APPS_UNREAD));
  });

  test('the page renders the tab', async () => {
    const m = await mountWith('/settings/accounts/apps', route({ view: VIEW }), <AccountsAppsPage />);
    cleanups.push(m.unmount);
    assert.ok(m.container.querySelector('[data-signin-addresses]'));
  });
});

describe('TC-1032-28 the dialog flow', () => {
  test('"What is it?" first; a device offers SAML only', async () => {
    const m = await mount({ view: VIEW });
    await click(button(m.container, 'ADD AN OUTSIDE APP'));
    const d = dialog()!;
    assert.ok(d.textContent?.includes(WHAT_IS_IT));
    assert.equal(WHAT_IS_IT, 'What is it?');
    assertAbsent(input(d, 'Name'), 'a field shows before the kind is chosen');
    await click(input(d, 'A network device'));
    assert.ok(input(d, 'Entity ID'));
    assert.ok(input(d, 'ACS addresses'));
    assertAbsent(input(d, 'Return addresses'), 'a device offers OIDC');
    assertAbsent(d.querySelector('button[aria-expanded]'), 'a device offers ADVANCED');
    assertAbsent(input(d, 'It signs in by SAML'));
  });

  test('a server defaults to OIDC, with SAML, loopback and the custom scheme under ADVANCED', async () => {
    const m = await mount({ view: VIEW });
    await click(button(m.container, 'ADD AN OUTSIDE APP'));
    const d = dialog()!;
    await click(input(d, 'A server or app'));
    assert.ok(input(d, 'Return addresses'), 'a server does not default to OIDC');
    assertAbsent(input(d, 'Entity ID'));
    assertAbsent(input(d, 'It signs in by SAML'), 'SAML shows outside ADVANCED');
    assertAbsent(input(d, "It signs in at this computer's own address"));
    assertAbsent(input(d, 'Address scheme'));
    await click(button(d, 'ADVANCED'));
    assert.ok(input(d, "It signs in at this computer's own address"));
    assert.ok(input(d, 'Address scheme'));
    await click(input(d, 'It signs in by SAML'));
    assert.ok(input(d, 'Entity ID'), 'SAML under ADVANCED does not switch the fields');
  });

  // F-1032-31: REMOVE asks first, naming the app; CANCEL sends nothing.
  test('REMOVE asks for confirmation naming the app before it sends the remove', async () => {
    const m = await mount({ view: VIEW });
    await click(button(m.container, 'REMOVE Firewall'));
    const box = confirmBox();
    assert.ok(box, 'REMOVE sent without asking');
    assert.ok(box.textContent?.includes(removeQuestion('Firewall')));
    assert.equal(removeQuestion('Firewall'), 'Remove Firewall? It stops signing people in until it is added again.');
    assert.equal(writes(m.calls).length, 0, 'the remove was sent before it was confirmed');
    await click(button(box, 'CANCEL'));
    assertAbsent(confirmBox(), 'the question stays after CANCEL');
    assert.equal(writes(m.calls).length, 0, 'CANCEL sent the remove');
    await click(button(m.container, 'REMOVE Firewall'));
    await click(button(confirmBox()!, 'REMOVE'));
    const sent = writes(m.calls);
    assert.equal(sent.length, 1);
    assert.equal(sent[0].method, 'DELETE');
    assert.equal(new URL(sent[0].url, 'http://x').pathname, '/api/identity/clients/ext-2');
    assertAbsent(confirmBox(), 'the question stays after REMOVE');
  });

  test("an api 400 sentence is shown verbatim beside the field it names", async () => {
    const sentence = 'A return address must start with https:// (http:// only for this computer\'s own address, and only when you say the app signs in there).';
    const m = await mount({
      view: VIEW,
      write: () => json(400, { error: sentence, code: 'invalid_client_address', field: 'redirectUris', correlationId: 'c1' }),
    });
    await click(button(m.container, 'ADD AN OUTSIDE APP'));
    const d = dialog()!;
    await click(input(d, 'A server or app'));
    await type(input(d, 'Name'), 'Grafana');
    await type(input(d, 'Return addresses') as unknown as HTMLInputElement, 'http://grafana.example/cb');
    await click(button(d, 'ADD'));
    const shown = dialog()!.querySelector('[data-field="redirectUris"] [data-field-error="redirectUris"]');
    assert.equal(shown?.textContent, sentence);
  });
});
