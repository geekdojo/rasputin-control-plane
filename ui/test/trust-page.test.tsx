// The DOM must exist before react-dom loads: keep this import first.
import { click, json, render, stubFetch, type Route } from './dom';
import { win } from './dom-globals';
import assert from 'node:assert/strict';
import { afterEach, describe, test } from 'node:test';
import TrustPage from '../app/trust/page';
import { chromiumPolicyCommand } from '../lib/trust-commands';

// geekdojo/geekdojo-brain#219: the trust page's Linux certificate steps, the
// removed click-through hint, the by-address sentence, and CONTINUE SECURELY's
// target. render() runs the forbidden-word scan on every page drawn here
// (TC-219-13).

const NAMED = (): Response => json(200, { clusterHostname: 'home1.local' });
const REPLACEMENT =
  "Install the certificate first. A certificate warning on a sign-in page means it isn't your Rasputin, so don't sign in past one.";
const BY_ADDRESS = 'You reached this system by its address';

const cleanups: Array<() => Promise<void> | void> = [];
afterEach(async () => {
  while (cleanups.length) await cleanups.pop()?.();
});

/** Renders the real TrustPage at url, with /api/setup/state answered by answer. */
async function trust(url: string, answer: () => Response = NAMED) {
  win.happyDOM.setURL(url);
  cleanups.push(() => win.happyDOM.setURL('http://localhost/'));
  const route: Route = ({ url: u }) => (u.endsWith('/api/setup/state') ? answer() : undefined);
  const f = stubFetch(route);
  cleanups.push(f.restore);
  const r = await render(<TrustPage />);
  cleanups.push(r.unmount);
  const text = () => (r.container.textContent ?? '').replace(/\s+/g, ' ');
  const httpsLinks = () => Array.from(r.container.querySelectorAll('a[href^="https://"]'));
  const continueHref = () => {
    const links = httpsLinks();
    assert.equal(links.length, 1, 'exactly one HTTPS link');
    return links[0].getAttribute('href');
  };
  const label = (name: string) => {
    const el = Array.from(r.container.querySelectorAll('section div')).find((d) => (d.textContent ?? '').trim() === name);
    assert.ok(el, `no ${name} label`);
    return el;
  };
  const linuxBlocks = () =>
    Array.from((label('LINUX').closest('section') as Element).querySelectorAll('pre')).map((p) => p.textContent ?? '');
  return { r, text, httpsLinks, continueHref, label, linuxBlocks };
}

const FOLLOWING = 4; // Node.DOCUMENT_POSITION_FOLLOWING

describe('the trust page offers no way past the certificate step', () => {
  test('TC-219-01: one HTTPS link, CONTINUE SECURELY, after WINDOWS and after the Chrome/Chromium step', async () => {
    const p = await trust('http://home1.local/trust');
    const links = p.httpsLinks();
    assert.equal(links.length, 1);
    assert.equal((links[0].textContent ?? '').trim(), 'CONTINUE SECURELY');
    assert.ok(p.label('WINDOWS').compareDocumentPosition(links[0]) & FOLLOWING, 'after the WINDOWS section');
    const chromium = Array.from(p.r.container.querySelectorAll('pre')).find(
      (e) => e.textContent === chromiumPolicyCommand('http://home1.local/mesh-ca.pem'),
    );
    assert.ok(chromium, 'the Chrome/Chromium command block');
    assert.ok(chromium.compareDocumentPosition(links[0]) & FOLLOWING, 'after the Chrome/Chromium step');
  });

  test('TC-219-02: the click-through hint is gone and the replacement sentence is shown', async () => {
    const t = (await trust('http://home1.local/trust')).text();
    for (const gone of ['In a hurry', 'accept your browser', 'without installing']) assert.ok(!t.includes(gone), gone);
    assert.ok(t.includes(REPLACEMENT));
  });
});

describe('CONTINUE SECURELY goes to /login on the cluster name', () => {
  test('TC-219-03: ?next=signup survives', async () => {
    assert.equal((await trust('http://home1.local/trust?next=signup')).continueHref(), 'https://home1.local/login?next=signup');
  });

  test('TC-219-04: no query, no next', async () => {
    assert.equal((await trust('http://home1.local/trust')).continueHref(), 'https://home1.local/login');
  });

  // TC-219-05: an allow-list. The empty value cannot be searched for, so its
  // check is the href and the absence of "next=" anywhere.
  for (const value of ['https://example.com', 'SIGNUP', 'signup2', '', 'javascript:alert(1)']) {
    test(`TC-219-05: next=${value} is dropped and never echoed`, async () => {
      const p = await trust(`http://home1.local/trust?next=${value}`);
      assert.equal(p.continueHref(), 'https://home1.local/login');
      const needle = value === '' ? 'next=' : value;
      // The https:// prefix the CONTINUE link carries anyway is not counted.
      const all = [p.r.container.textContent ?? ''];
      for (const el of Array.from(p.r.container.querySelectorAll('*'))) {
        for (const a of Array.from(el.attributes)) all.push(a.value);
      }
      const hits = all.filter((s) => s.includes(needle));
      assert.deepEqual(hits, [], `${needle} appears in the page`);
    });
  }
});

describe('reached by address', () => {
  test('TC-219-06: the by-address sentence, the name as the target, the CA still from the address', async () => {
    const p = await trust('http://192.168.1.10/trust?next=signup');
    assert.ok(
      p.text().includes(
        'You reached this system by its address. You can install the certificate here, but signing in needs https://home1.local.',
      ),
      p.text(),
    );
    assert.equal(p.continueHref(), 'https://home1.local/login?next=signup');
    for (const cmd of p.linuxBlocks()) assert.ok(cmd.startsWith('curl -fsS http://192.168.1.10/mesh-ca.pem '), cmd);
  });

  test('TC-219-07: reached by name, no by-address sentence', async () => {
    assert.ok(!(await trust('http://home1.local/trust')).text().includes(BY_ADDRESS));
  });

  const failures: Array<[string, () => Response]> = [
    ['500', () => json(500, { error: 'x' })],
    ['a rejected fetch', () => {
      throw new TypeError('network down');
    }],
    ['200 {}', () => json(200, {})],
    ['200 {clusterHostname: 7}', () => json(200, { clusterHostname: 7 })],
  ];
  for (const [name, answer] of failures) {
    test(`TC-219-08: setup state answering ${name}: no sentence, CONTINUE to the address`, async () => {
      const p = await trust('http://192.168.1.10/trust', answer);
      assert.ok(!p.text().includes(BY_ADDRESS));
      assert.equal(p.continueHref(), 'https://192.168.1.10/login');
    });
  }
});

describe('the Linux steps', () => {
  test('TC-219-09: Debian, Fedora, Chrome/Chromium from the shared builder, then Firefox unchanged', async () => {
    const p = await trust('http://home1.local/trust');
    const ca = 'http://home1.local/mesh-ca.pem';
    const chromium = chromiumPolicyCommand(ca);
    const firefox = `curl -fsS ${ca} -o rasputin-mesh-ca.pem && sudo install -Dm644 rasputin-mesh-ca.pem /usr/local/share/rasputin/mesh-ca.pem && sudo mkdir -p /etc/firefox/policies && printf '{"policies":{"Certificates":{"Install":["/usr/local/share/rasputin/mesh-ca.pem"]}}}\\n' | sudo tee /etc/firefox/policies/policies.json >/dev/null`;
    const blocks = p.linuxBlocks();
    assert.equal(blocks.length, 4);
    assert.ok(blocks[0].includes('update-ca-certificates'), 'Debian / Ubuntu first');
    assert.ok(blocks[1].includes('update-ca-trust'), 'Fedora / RHEL second');
    assert.equal(blocks[2], chromium, 'Chrome/Chromium third, from the shared builder');
    assert.equal(blocks[3], firefox, 'Firefox last, byte-identical apart from the host');
    for (const part of [
      'CACertificates',
      '/etc/chromium/policies/managed/rasputin-mesh-ca.json',
      '/etc/opt/chrome/policies/managed/rasputin-mesh-ca.json',
    ]) {
      assert.ok(chromium.includes(part), part);
    }
    const t = p.text();
    assert.ok(t.includes("Then, if you use Chrome, or Chromium installed from your distribution's packages, run this as well:"));
    assert.ok(t.includes("Chromium installed as a snap or Flatpak keeps its own settings, and this command doesn't reach it."));

    // The COPY value equals the shown text.
    let copied: string | undefined;
    Object.defineProperty(win.navigator, 'clipboard', {
      configurable: true,
      value: { writeText: async (v: string) => void (copied = v) },
    });
    cleanups.push(() => void delete (win.navigator as unknown as Record<string, unknown>).clipboard);
    const pre = Array.from(p.r.container.querySelectorAll('pre')).find((e) => e.textContent === chromium) as Element;
    await click(pre.parentElement?.querySelector('button') as Element);
    assert.equal(copied, chromium);
  });

  test('TC-219-10: the restart hint names every browser that needs its own command', async () => {
    const t = (await trust('http://home1.local/trust')).text();
    assert.ok(t.includes('On Linux, Chrome, Chromium and Firefox also need their own command above.'));
    assert.ok(!t.includes('On Linux, Firefox also needs the extra command above.'));
  });
});
