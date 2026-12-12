// TC-988-08: every DOM test asserts the forbidden-words scan, because
// render() and click() run it (geekdojo/geekdojo-brain#988).
import { assertNoForbiddenWords, button, click, json, render } from './dom';
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { useState } from 'react';
import MeshLayout from '../app/(authed)/mesh/layout';
import { AccountsScreen } from '../components/accounts/AccountsScreen';
import { AccountsStrip } from '../components/accounts/AccountsStrip';
import { accountsRoute, apiState, MAYA, KIM, mountWith, STATUS } from './accounts-harness';

test('TC-988-08: render() fails on a forbidden word in the text, naming it', async () => {
  await assert.rejects(render(<p>Headscale is down</p>), /forbidden word.*the text reads "Headscale"/);
});

test('TC-988-08: render() fails on a forbidden word in a title, naming the attribute', async () => {
  await assert.rejects(
    render(<button title="Restart Headscale">restart</button>),
    /the title attribute of <button> reads "Headscale"/,
  );
});

function Reveal() {
  const [shown, setShown] = useState(false);
  return (
    <button type="button" onClick={() => setShown(true)}>
      {shown ? 'Headscale' : 'show'}
    </button>
  );
}

test('TC-988-08: click() fails when the re-render shows a forbidden word', async () => {
  assert.equal(document.body.textContent?.includes('Headscale'), false, 'an earlier test left its page behind');
  const r = await render(<Reveal />);
  const b = r.container.querySelector('button');
  assert.ok(b);
  await assert.rejects(click(b), /the text reads "Headscale"/);
  await r.unmount();
});

test('TC-988-08: a page with none renders', async () => {
  const r = await render(<p title="Restart the mesh">The mesh is down</p>);
  await r.unmount();
});

// TC-1020-37: the Accounts page, GIVE ACCESS and the person drawer render
// inside the scan (render() and click() run it) and show no forbidden word.
test('TC-1020-37: the Accounts page, GIVE ACCESS and the drawer show no forbidden word', async () => {
  const m = await mountWith('/settings/accounts', accountsRoute(apiState()), <AccountsScreen go={() => {}} />);
  try {
    assert.ok((m.container.textContent ?? '').includes('PEOPLE'), 'the page rendered');
    const waiting = m.container.querySelector(`tr[data-person="${MAYA.id}"]`);
    assert.ok(waiting);
    await click(button(waiting, 'GIVE ACCESS…'));
    assert.ok(document.querySelector(`[role="dialog"][aria-label="GIVE ACCESS TO ${MAYA.username}"]`), 'GIVE ACCESS opened');
    assertNoForbiddenWords(document.body);
    await click(button(document.querySelector('[role="dialog"]') as Element, 'CANCEL'));
    await click(button(m.container, KIM.username));
    assert.ok(document.querySelector(`[role="dialog"][aria-label="${KIM.username}"]`), 'the drawer opened');
    assertNoForbiddenWords(document.body);
  } finally {
    await m.unmount();
  }
});

// TC-1020-37, F-1020-24: the Accounts strip for every identity state the api
// returns (api/internal/identitystate/state.go's State constants, written out
// here rather than read from the map under test), "unknown", and a value the
// page does not know. Each renders inside the scan, reads its fixed word, and
// never the api's slug.
const IDENTITY_STATES: Array<[string, string]> = [
  ['ready', 'READY'],
  ['starting', 'STARTING'],
  ['upgrading', 'UPGRADING'],
  ['paused', 'PAUSED'],
  ['database-down', 'DATABASE DOWN'],
  ['held', 'HELD'],
  ['out-of-memory', 'OUT OF MEMORY'],
  ['failed', 'FAILED'],
  ['unreachable', 'UNREACHABLE'],
  ['blank', 'DATA MISSING'],
  ['apps-paused', 'APPS PAUSED'],
  ['history-behind', 'HISTORY BEHIND'],
  ['features-mismatch', 'FEATURES MISMATCH'],
  ['features-unchecked', 'FEATURES UNCHECKED'],
  ['realm-unchecked', 'DATA UNCHECKED'],
  ['unknown', 'UNKNOWN'],
  ['realm-moved', 'NOT READY'],
];

for (const [state, want] of IDENTITY_STATES) {
  test(`TC-1020-37: the Accounts strip on identity state ${state} reads SIGN-IN ${want} and no forbidden word`, async () => {
    const r = await render(<AccountsStrip status={{ ...STATUS, identity: state }} people={3} waiting={1} />);
    try {
      const t = r.container.textContent ?? '';
      assert.ok(t.includes(`SIGN-IN ${want}`), t);
    } finally {
      await r.unmount();
    }
  });
}

// F-1020-32: the Mesh strip for each backend value the api's mesh clients
// return (api/internal/mesh: RealClient "headscale", MockClient "mock",
// UnavailableClient "unavailable"), with the mock and unavailable banners,
// inside the scan. The real coordinator's value is the engine's name.
for (const [backend, want] of [
  ['headscale', 'real'],
  ['mock', 'mock'],
  ['unavailable', 'unavailable'],
]) {
  test(`F-1020-32: the Mesh strip on backend ${backend} reads "backend: ${want}" and no forbidden word`, async () => {
    const env = {
      backend,
      loginServer: 'https://mesh.bench.local',
      defaultUser: 'rasputin',
      state: { drift: false, pending: false, lastApplied: '' },
    };
    const m = await mountWith(
      '/mesh',
      (c) => (c.url.endsWith('/api/mesh/state') ? json(200, env) : undefined),
      <MeshLayout>
        <p>PAGE</p>
      </MeshLayout>,
    );
    try {
      assert.ok(m.text().includes(`backend: ${want}`), m.text());
      assertNoForbiddenWords(document.body);
    } finally {
      await m.unmount();
    }
  });
}
