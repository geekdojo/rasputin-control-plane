// The DOM must exist before react-dom loads: keep this import first.
import { button, click, json, render, settle, stubFetch, type, type Call } from './dom';
import assert from 'node:assert/strict';
import { afterEach, describe, test } from 'node:test';
import { RestoreAppDataModal } from '../components/RestoreAppDataModal';
import { mintArchiveKey } from '../lib/archive-key';
import type { App, AppRestoreGeneration, AppRestoreSources } from '../lib/types';

// Restore's backup-generation group while a restore is in flight
// (geekdojo/geekdojo-brain#1020, F-1020-33): the chosen generation must still
// read as chosen, and the choice must not change mid-restore.

const cleanups: Array<() => Promise<void> | void> = [];
afterEach(async () => {
  while (cleanups.length) await cleanups.pop()?.();
});

const pathOf = (c: Call) => new URL(c.url, 'http://localhost').pathname;

function generation(id: string, createdAt: string, ageHuman: string): AppRestoreGeneration {
  return {
    id,
    createdAt,
    ageHuman,
    complete: true,
    volumes: [{ volume: 'data', class: 'critical', sizeBytes: 1024, fileCount: 3, restorable: true }],
    matchedBy: 'appId',
    restorable: true,
  };
}

// TC-1020-39: the generation group while the restore POST is held pending.
describe('TC-1020-39 the chosen backup stays visible while a restore is in flight', () => {
  test('no radio is both checked and disabled, the choice holds, and the POST carries the newest generation', async () => {
    const minted = await mintArchiveKey(new TextEncoder().encode('a test passphrase for the app restore'));
    const k = minted.archiveKey;
    const newest = generation('gen-new', '2026-12-15T00:00:00Z', '1 day ago');
    const older = generation('gen-old', '2026-12-01T00:00:00Z', '15 days ago');
    const app = { id: 'a1', name: 'notes', targetNode: 'cp-1' } as App;
    const sources: AppRestoreSources = {
      appId: app.id,
      appName: app.name,
      installed: true,
      nodeId: 'cp-1',
      nodeOnline: true,
      marker: {
        markerVersion: 1,
        createdAt: '2026-11-01T00:00:00Z',
        clusterId: 'mu',
        partUuid: 'p-1',
        keyId: k.keyId,
        keyAlg: k.alg,
        publicKey: k.publicKey,
        wrappedByPassphrase: k.wrappedByPassphrase,
        wrappedByRecoveryCode: k.wrappedByRecoveryCode,
      },
      declaredVolumes: [{ name: 'data', backup: 'critical', quiesce: 'none' }],
      generations: [newest, older],
    };

    let release: () => void = () => {};
    const held = new Promise<Response>((res) => {
      release = () => res(json(202, { job: { id: 'j1' }, detail: 'The restore is running.' }));
    });
    const f = stubFetch((c) => {
      const p = pathOf(c);
      if (p === `/api/apps/${app.id}/restore-sources` && c.method === 'GET') return json(200, sources);
      if (p === `/api/apps/${app.id}/restore` && c.method === 'POST') return held;
      return undefined;
    });
    cleanups.push(f.restore);
    const restorePost = () => f.calls.find((c) => c.method === 'POST' && pathOf(c) === `/api/apps/${app.id}/restore`);

    const r = await render(<RestoreAppDataModal app={app} onClose={() => {}} />);
    // Released before unmount, so no fetch is left pending past the test.
    cleanups.push(r.unmount, () => release());
    const radioOf = (g: AppRestoreGeneration) => document.querySelector(`input[type="radio"][aria-label="Generation ${g.id}"]`) as HTMLInputElement;
    const group = document.querySelector('[role="radiogroup"][aria-label="Backup generation"]');
    assert.ok(group, 'no Backup generation group');
    assert.equal(radioOf(newest).checked, true, 'the newest generation is preselected');

    await click(button(document.body, 'RECOVERY CODE'));
    await type(document.querySelector('#app-restore-recovery-code') as HTMLInputElement, minted.recoveryCode);
    await click(document.querySelector('input[type="checkbox"]') as HTMLInputElement);
    await click(button(document.body, `Restore data of ${app.name}`));
    // The POST starts only after the in-browser unwrap: wait on that fact, with a cap on tries.
    for (let n = 0; n < 200 && !restorePost(); n++) await settle();
    assert.ok(restorePost(), 'the restore POST was never sent');

    // While the POST is pending.
    const inputs = Array.from(group.querySelectorAll('input'));
    assert.equal(inputs.length, 2);
    for (const i of inputs) assert.ok(!(i.checked && i.disabled), `${i.getAttribute('aria-label')} is both checked and disabled`);
    assert.equal(radioOf(newest).checked, true);
    await click(radioOf(older));
    assert.equal(radioOf(newest).checked, true, 'the choice holds mid-restore');
    assert.equal(radioOf(older).checked, false);

    release();
    await settle();
    // Only generationId is read from the body, which also carries the unwrapped key.
    const sent = (JSON.parse(restorePost()?.body ?? '{}') as { generationId?: unknown }).generationId;
    assert.equal(sent, newest.id);
  });
});
