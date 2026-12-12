// TC-988-08: every DOM test asserts the forbidden-words scan, because
// render() and click() run it (geekdojo/geekdojo-brain#988).
import { assertNoForbiddenWords, button, click, render } from './dom';
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { useState } from 'react';
import { AccountsScreen } from '../components/accounts/AccountsScreen';
import { accountsRoute, apiState, MAYA, KIM, mountWith } from './accounts-harness';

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
