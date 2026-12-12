// The DOM must exist before react-dom loads: keep this import first.
import { json, render, settle } from '../test/dom';
import { ADMIN_CAPS } from '../test/me-fixtures';
import assert from 'node:assert/strict';
import { afterEach, describe, test } from 'node:test';
import { act, useState } from 'react';
// Non-public Next paths, as in test/authed-layout.test.tsx: Next publishes no
// way to give a test its router or pathname; if an upgrade moves these
// modules, the test build fails until the imports are updated.
import { AppRouterContext, type AppRouterInstance } from 'next/dist/shared/lib/app-router-context.shared-runtime';
import { PathnameContext } from 'next/dist/shared/lib/hooks-client-context.shared-runtime';
import AuthedLayout from '../app/(authed)/layout';
import SettingsLayout from '../app/(authed)/settings/layout';
import SettingsClusterPage from '../app/(authed)/settings/cluster/page';
import { PageTabs, SectionLabel, type PageTab } from './kit';

// TC-1019-09 and TC-1019-10 (geekdojo/geekdojo-brain#1019): the kit's tab
// strip and section label.

const cleanups: Array<() => Promise<void> | void> = [];
afterEach(async () => {
  while (cleanups.length) await cleanups.pop()?.();
});

/**
 * Records every scrollIntoView call's element until restored. Assertions name
 * the elements (id or href) rather than compare them: a failing deepEqual on
 * DOM nodes walks the whole document to print its diff.
 */
function spyScroll(): { targets: Element[]; names: () => string[] } {
  const proto = window.Element.prototype as unknown as { scrollIntoView: (...a: unknown[]) => void };
  const real = proto.scrollIntoView;
  const targets: Element[] = [];
  proto.scrollIntoView = function (this: Element) {
    targets.push(this);
  };
  cleanups.push(() => {
    proto.scrollIntoView = real;
  });
  return { targets, names: () => targets.map((e) => e.id || e.getAttribute('href') || e.tagName) };
}

const TABS: PageTab[] = [
  { label: 'ONE', href: '/x' },
  { label: 'TWO', href: '/x/two', badge: 2 },
  { label: 'THREE', href: '/x/three', badge: 0 },
];

describe('TC-1019-09 PageTabs: badge, secondary variant, the active tab kept in view', () => {
  test('a badge above 0 adds (n); 0 or none adds nothing', async () => {
    const r = await render(
      <PathnameContext.Provider value="/x">
        <PageTabs label="Things" tabs={TABS} />
      </PathnameContext.Provider>,
    );
    cleanups.push(r.unmount);
    const links = Array.from(r.container.querySelectorAll('a')).map((a) => (a.textContent ?? '').trim());
    assert.deepEqual(links, ['ONE', 'TWO (2)', 'THREE']);
  });

  test('the secondary variant renders a different style from primary', async () => {
    const styles: string[] = [];
    for (const variant of ['primary', 'secondary'] as const) {
      const r = await render(
        <PathnameContext.Provider value="/x">
          <PageTabs label="Things" tabs={TABS} variant={variant} />
        </PathnameContext.Provider>,
      );
      const nav = r.container.querySelector('nav[aria-label="Things"]');
      const active = r.container.querySelector('a[aria-current="page"]');
      assert.ok(nav && active, variant);
      styles.push(`${nav.getAttribute('style')}|${active.getAttribute('style')}`);
      await r.unmount();
    }
    assert.notEqual(styles[0], styles[1]);
  });

  test('a pathname change scrolls the new active tab into view', async () => {
    const spy = spyScroll();
    let go: (p: string) => void = () => {};
    function Harness() {
      const [path, setPath] = useState('/x');
      go = setPath;
      return (
        <PathnameContext.Provider value={path}>
          <PageTabs label="Things" tabs={TABS} />
        </PathnameContext.Provider>
      );
    }
    const r = await render(<Harness />);
    cleanups.push(r.unmount);
    assert.equal(r.container.querySelector('a[href="/x"]')?.getAttribute('aria-current'), 'page');
    assert.deepEqual(spy.names(), ['/x'], 'the first active tab is scrolled to on mount');
    await act(async () => go('/x/two'));
    await settle();
    assert.equal(r.container.querySelector('a[href="/x/two"]')?.getAttribute('aria-current'), 'page');
    assert.deepEqual(spy.names(), ['/x', '/x/two'], 'the new active tab, once');
  });
});

describe('TC-1019-10 SectionLabel id and landing on a deep link', () => {
  test('carries its id, and scrolls itself into view only when the hash names it', async () => {
    for (const [hash, scrolled] of [
      ['#metrics-and-logs', true],
      ['', false],
      ['#network-dns', false],
    ] as const) {
      window.history.replaceState(null, '', `/settings/cluster${hash}`);
      const spy = spyScroll();
      const r = await render(<SectionLabel id="metrics-and-logs">METRICS &amp; LOGS</SectionLabel>);
      const el = r.container.querySelector('#metrics-and-logs');
      assert.ok(el, 'the label carries its id');
      assert.deepEqual(spy.names(), scrolled ? ['metrics-and-logs'] : [], `hash ${hash || '(none)'}`);
      await r.unmount();
      await cleanups.pop()?.();
    }
    window.history.replaceState(null, '', '/');
  });

  test('through the real signed-in layout, the label scrolls once the LOADING screen gives way', async () => {
    window.history.replaceState(null, '', '/settings/cluster#metrics-and-logs');
    cleanups.push(() => window.history.replaceState(null, '', '/'));
    const spy = spyScroll();
    let releaseMe: () => void = () => {};
    const me = new Promise<void>((resolve) => (releaseMe = resolve));
    const real = globalThis.fetch;
    globalThis.fetch = (async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.endsWith('/api/auth/me')) {
        await me;
        return json(200, { sub: 's', name: 'b-1', roles: ['admin'], capabilities: ADMIN_CAPS, role: 'admin' });
      }
      return json(404, { error: 'not found' });
    }) as typeof fetch;
    cleanups.push(() => {
      globalThis.fetch = real;
    });
    const noop = () => {};
    const router = { back: noop, forward: noop, refresh: noop, push: noop, prefetch: noop, replace: noop } as unknown as AppRouterInstance;
    const r = await render(
      <AppRouterContext.Provider value={router}>
        <PathnameContext.Provider value="/settings/cluster">
          <AuthedLayout>
            <SettingsLayout>
              <SettingsClusterPage />
            </SettingsLayout>
          </AuthedLayout>
        </PathnameContext.Provider>
      </AppRouterContext.Provider>,
    );
    cleanups.push(r.unmount);
    assert.ok((r.container.textContent ?? '').includes('LOADING'), 'the layout is still loading');
    assert.ok(!r.container.querySelector('#metrics-and-logs'));
    releaseMe();
    await settle();
    const label = r.container.querySelector('#metrics-and-logs');
    assert.ok(label, 'the section rendered');
    assert.ok(spy.targets.includes(label), 'the METRICS & LOGS label scrolled itself into view');
    assert.deepEqual(spy.names().filter((n) => !n.startsWith('/')), ['metrics-and-logs'], 'no other section scrolled');
  });
});
