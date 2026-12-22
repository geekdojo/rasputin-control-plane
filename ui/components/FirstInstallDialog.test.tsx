// The DOM must exist before react-dom loads: keep this import first.
import { button, click, render, settle } from '../test/dom';
import { win } from '../test/dom-globals';
import assert from 'node:assert/strict';
import { afterEach, describe, test } from 'node:test';
import { act } from 'react';
import { ApiError } from '../lib/api';
import type { InstallReportDecision, InstallReportSource } from '../lib/types';
import {
  BODY,
  FirstInstallDialog,
  INSTALL_REPORT_SOURCES,
  OPENED,
  SAVE_FAILED,
  TITLE,
  installReportURL,
} from './FirstInstallDialog';

// The first-install report dialog (geekdojo/geekdojo-brain#1209),
// TC-1209-21 to TC-1209-26 and TC-1209-31.

const cleanups: Array<() => Promise<void> | void> = [];
afterEach(async () => {
  while (cleanups.length) await cleanups.pop()?.();
});

const SLUGS: InstallReportSource[] = ['search', 'youtube', 'reddit-forum', 'social', 'directory', 'friend', 'other', 'unknown'];

interface Activation {
  href: string | null;
  defaultPrevented: boolean;
}

/**
 * Records every click that reaches document in the BUBBLE phase, after the
 * dialog's own handler (F-1209-10): the link it activated, if any, and
 * whether the dialog prevented it. Then it prevents the default, so happy-dom
 * never navigates.
 */
function watchClicks(): { anchors: () => Activation[]; allowed: () => Activation[] } {
  const seen: Activation[] = [];
  const onClick = (e: Event) => {
    const a = (e.target as Element | null)?.closest?.('a') ?? null;
    if (a) seen.push({ href: a.getAttribute('href'), defaultPrevented: e.defaultPrevented });
    e.preventDefault();
  };
  document.addEventListener('click', onClick);
  cleanups.push(() => document.removeEventListener('click', onClick));
  return { anchors: () => seen.slice(), allowed: () => seen.filter((s) => !s.defaultPrevented) };
}

interface Mounted {
  decided: InstallReportDecision[];
  order: string[];
  closes: () => number;
  dialog: () => HTMLElement;
  report: () => HTMLAnchorElement;
  skip: () => HTMLButtonElement;
  select: () => HTMLSelectElement;
  text: () => string;
}

/**
 * Renders the dialog. decide answers each onDecide; the default resolves at
 * once.
 */
async function mount(decide: () => Promise<unknown> = () => Promise.resolve({})): Promise<Mounted> {
  const decided: InstallReportDecision[] = [];
  const order: string[] = [];
  let closes = 0;
  const r = await render(
    <FirstInstallDialog
      onDecide={(d) => {
        decided.push(d);
        order.push('decide');
        return decide().then((v) => {
          order.push('resolved');
          return v;
        });
      }}
      onClose={() => {
        closes++;
        order.push('close');
      }}
    />,
  );
  cleanups.push(r.unmount);
  const dialog = () => {
    const d = document.querySelector('[role="dialog"]');
    assert.ok(d, 'no dialog');
    return d as HTMLElement;
  };
  const report = () => {
    const a = dialog().querySelector('a');
    assert.ok(a, 'no Report link');
    return a as HTMLAnchorElement;
  };
  return {
    decided,
    order,
    closes: () => closes,
    dialog,
    report,
    skip: () => button(dialog(), 'Skip'),
    select: () => {
      const s = dialog().querySelector('select');
      assert.ok(s, 'no select');
      return s as HTMLSelectElement;
    },
    text: () => dialog().textContent ?? '',
  };
}

async function choose(select: HTMLSelectElement, value: string): Promise<void> {
  await act(async () => {
    const setter = Object.getOwnPropertyDescriptor(Object.getPrototypeOf(select), 'value')?.set;
    setter?.call(select, value);
    select.dispatchEvent(new win.Event('change', { bubbles: true }) as unknown as Event);
  });
}

function keydown(el: Element, key: string): KeyboardEvent {
  const e = new win.KeyboardEvent('keydown', { key, bubbles: true, cancelable: true }) as unknown as KeyboardEvent;
  el.dispatchEvent(e);
  return e;
}

async function pressEscape(): Promise<void> {
  await act(async () => {
    keydown(document.body, 'Escape');
  });
  await settle();
}

function deferred(): { promise: Promise<unknown>; resolve: () => void } {
  let resolve: () => void = () => {};
  const promise = new Promise<unknown>((r) => {
    resolve = () => r({});
  });
  return { promise, resolve };
}

describe('TC-1209-21 exact copy, no preselection', () => {
  test('title, body, label, actions, no repeat-install line, blank select focused', async () => {
    const m = await mount();
    const h = m.dialog().querySelector('h2');
    assert.equal(h?.textContent, 'Rasputin is ready. Help us count installs?');
    assert.equal(TITLE, 'Rasputin is ready. Help us count installs?');
    assert.ok(m.text().includes('This opens a thank-you page on rasputin.geekdojo.com, which counts installs.'), 'body');
    assert.equal(BODY, 'This opens a thank-you page on rasputin.geekdojo.com, which counts installs.');
    const label = m.select().closest('label');
    assert.ok((label?.textContent ?? '').includes('Where did you first hear about Rasputin?'), 'select label');
    assert.equal((m.report().textContent ?? '').trim(), 'Report this install');
    assert.equal((m.skip().textContent ?? '').trim(), 'Skip');
    assert.ok(!/first install|skip if|isn't your first/i.test(m.text()), `repeat-install copy: ${m.text()}`);
    assert.equal(m.select().value, '');
    const blank = Array.from(m.select().options).find((o) => o.value === '');
    assert.equal(blank?.textContent, 'No answer');
    assert.ok(document.activeElement === m.select(), 'focus is not on the select');
  });
});

describe('TC-1209-22 URL mapping and link attributes', () => {
  test('each slug and blank give the exact URL, a new tab, no referrer and no opener', async () => {
    const m = await mount();
    for (const slug of ['', ...SLUGS] as const) {
      await choose(m.select(), slug);
      const want = `https://rasputin.geekdojo.com/installed/${slug || 'unknown'}/`;
      const href = m.report().getAttribute('href');
      assert.equal(href, want, `href for ${slug || 'blank'}`);
      assert.ok(!href?.includes('?') && !href?.includes('#'), 'query or fragment');
      assert.equal(installReportURL(slug), want);
      assert.equal(m.report().getAttribute('target'), '_blank');
      const rel = (m.report().getAttribute('rel') ?? '').split(/\s+/);
      assert.ok(rel.includes('noopener') && rel.includes('noreferrer'), `rel ${rel.join(' ')}`);
    }
  });
});

describe('TC-1209-23 Report once, honest wording', () => {
  test('a double click decides once and opens once; Escape then CLOSE close once', async () => {
    const clicks = watchClicks();
    const m = await mount();
    await choose(m.select(), 'friend');
    const a = m.report();
    await act(async () => {
      a.click();
      a.click();
    });
    await settle();
    assert.deepEqual(m.decided, [{ choice: 'report', source: 'friend' }]);
    const seen = clicks.anchors();
    assert.equal(seen.length, 2, 'both clicks reached the listener');
    assert.equal(clicks.allowed().length, 1, 'default-allowed clicks');
    assert.equal(seen[0].defaultPrevented, false);
    assert.equal(seen[1].defaultPrevented, true);
    assert.equal(seen[0].href, 'https://rasputin.geekdojo.com/installed/friend/');
    assert.ok(m.text().includes(OPENED), `view: ${m.text()}`);
    assert.equal(OPENED, 'Opened the thank-you page on rasputin.geekdojo.com in a new tab.');
    assert.ok(!/count/i.test(m.text()), `the opened view says count: ${m.text()}`);
    await pressEscape();
    await click(button(m.dialog(), 'CLOSE'));
    assert.equal(m.decided.length, 1, 'onDecide calls');
    assert.equal(m.closes(), 1, 'onClose calls');
  });
});

describe('TC-1209-24 every decline opens nothing', () => {
  const ways: Array<[string, (m: Mounted) => Promise<void>]> = [
    ['Skip', (m) => click(m.skip())],
    ['Escape', () => pressEscape()],
    ['the X', (m) => click(button(m.dialog(), 'Close'))],
    [
      'the scrim',
      async () => {
        const scrim = document.querySelector('[data-scrim]');
        assert.ok(scrim, 'no scrim');
        await click(scrim);
      },
    ],
  ];
  for (const [name, decline] of ways) {
    test(`${name}: one skip with no source, onClose after it resolves, no link activated`, async () => {
      const clicks = watchClicks();
      const answer = deferred();
      const m = await mount(() => answer.promise);
      await decline(m);
      assert.equal(m.decided.length, 1, 'onDecide calls');
      assert.deepEqual(m.decided[0], { choice: 'skip' });
      assert.ok(!('source' in m.decided[0]), 'a skip carried a source key');
      assert.equal(m.closes(), 0, 'onClose before onDecide resolved');
      answer.resolve();
      await settle();
      assert.deepEqual(m.order, ['decide', 'resolved', 'close']);
      assert.equal(clicks.anchors().length, 0, 'a link was activated');
    });
  }
});

describe('TC-1209-25 a save failure is shown', () => {
  const LOCKED = 'Administrator tools are locked while Rasputin applies its sign-in rules. They unlock when it finishes.';
  test("Report: the api's sentence, with CLOSE", async () => {
    watchClicks();
    const m = await mount(() =>
      Promise.reject(new ApiError(`/api/setup/install-report → 423: ${LOCKED}`, 423, LOCKED)),
    );
    await click(m.report());
    assert.ok(m.text().includes(LOCKED), `view: ${m.text()}`);
    assert.ok(button(m.dialog(), 'CLOSE'));
    assert.ok(!m.text().includes('/api/') && !m.text().includes('→'), `raw message shown: ${m.text()}`);
  });
  test('Skip: the fallback sentence for a plain Error, with CLOSE', async () => {
    const m = await mount(() => Promise.reject(new Error('fetch failed: http://localhost/api/setup/install-report')));
    await click(m.skip());
    assert.ok(m.text().includes(SAVE_FAILED), `view: ${m.text()}`);
    assert.equal(SAVE_FAILED, "Rasputin couldn't save your choice, so it may ask again the next time you open Nodes.");
    assert.ok(button(m.dialog(), 'CLOSE'));
    assert.ok(!m.text().includes('fetch failed') && !m.text().includes('http'), `raw message shown: ${m.text()}`);
    assert.equal(m.closes(), 0, 'a failed skip closed the dialog');
  });
});

describe('TC-1209-26 equally accessible actions (F-1209-03)', () => {
  test('same role, same look, both enabled and after the select in the tab order', async () => {
    const m = await mount();
    const report = m.report();
    const skip = m.skip();
    assert.equal(report.getAttribute('role'), 'button');
    assert.equal(skip.tagName, 'BUTTON');
    assert.equal(skip.disabled, false);
    assert.ok(!report.hasAttribute('aria-disabled') && !report.hasAttribute('disabled'), 'Report disabled');
    for (const [name, el] of [['Report', report], ['Skip', skip]] as const) {
      assert.ok(el.tabIndex >= 0, `${name} tabIndex ${el.tabIndex}`);
      assert.ok(el.getAttribute('tabindex') !== '-1', `${name} has tabindex -1`);
      // DOCUMENT_POSITION_FOLLOWING: el comes after the select.
      assert.ok(m.select().compareDocumentPosition(el) & 4, `${name} does not follow the select`);
    }
    assert.equal(report.className, skip.className);
    assert.ok(report.className !== '', 'no shared class');
    assert.equal(report.getAttribute('style'), skip.getAttribute('style'));
  });

  for (const key of ['Enter', ' ']) {
    test(`${JSON.stringify(key)} on Report: one default-allowed activation and one report`, async () => {
      const clicks = watchClicks();
      const m = await mount();
      await choose(m.select(), 'directory');
      const a = m.report();
      let first: KeyboardEvent | undefined;
      let second: KeyboardEvent | undefined;
      await act(async () => {
        first = keydown(a, key);
        second = keydown(a, 'Enter');
      });
      await settle();
      assert.equal(first?.defaultPrevented, true, 'the keydown was not prevented');
      assert.equal(second?.defaultPrevented, true, 'the second keydown was not prevented');
      const allowed = clicks.allowed();
      assert.equal(allowed.length, 1, 'default-allowed activations');
      assert.equal(allowed[0].href, 'https://rasputin.geekdojo.com/installed/directory/');
      assert.deepEqual(m.decided, [{ choice: 'report', source: 'directory' }]);
    });

    test(`${JSON.stringify(key)} on Skip: one skip and no link activation`, async () => {
      const clicks = watchClicks();
      const m = await mount();
      let e: KeyboardEvent | undefined;
      await act(async () => {
        e = keydown(m.skip(), key);
      });
      await settle();
      assert.equal(e?.defaultPrevented, true, 'the keydown was not prevented');
      assert.deepEqual(m.decided, [{ choice: 'skip' }]);
      assert.equal(clicks.anchors().length, 0, 'a link was activated');
    });
  }

  test('a key other than Enter or Space does nothing', async () => {
    const m = await mount();
    let e: KeyboardEvent | undefined;
    await act(async () => {
      e = keydown(m.report(), 'a');
    });
    assert.equal(e?.defaultPrevented, false);
    assert.equal(m.decided.length, 0);
  });
});

describe('TC-1209-31 the TS types mirror the Go slugs', () => {
  test('INSTALL_REPORT_SOURCES holds the 8 slugs, with their labels', () => {
    // A Record over the union: the compiler fails this file if the union
    // gains or loses a member.
    const all: Record<InstallReportSource, true> = {
      search: true,
      youtube: true,
      'reddit-forum': true,
      social: true,
      directory: true,
      friend: true,
      other: true,
      unknown: true,
    };
    assert.deepEqual(Object.keys(all), SLUGS);
    assert.deepEqual(
      INSTALL_REPORT_SOURCES.map((s) => s.value),
      SLUGS,
    );
    assert.deepEqual(
      INSTALL_REPORT_SOURCES.map((s) => s.label),
      [
        'A search engine',
        'YouTube',
        'Reddit or a forum',
        'Social media',
        'A directory of self-hosted apps',
        'A friend or colleague',
        'Somewhere else',
        "I don't remember",
      ],
    );
  });
});

