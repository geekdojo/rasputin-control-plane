// The DOM must exist before react-dom loads: keep this import first.
import { button, click, json, render, settle, stubFetch, type, type Call, type Rendered } from './dom';
import assert from 'node:assert/strict';
import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { afterEach, describe, mock, test } from 'node:test';
import { act, type ReactElement } from 'react';
// Non-public Next path, as in test/shells.test.tsx (F-1005-32).
import { AppRouterContext, type AppRouterInstance } from 'next/dist/shared/lib/app-router-context.shared-runtime';
import { RESTORE_BACK, RESTORE_GUIDANCE, RESTORE_READ_MS, RESTORE_WAITING, RestoreWaiting } from '../components/RestoreWaiting';
import RestorePage from '../app/restore/page';
import { mintArchiveKey } from '../lib/archive-key';

// The restore page's wait for the restarted api, and its copy
// (geekdojo/geekdojo-brain#1023).

const cleanups: Array<() => Promise<void> | void> = [];
afterEach(async () => {
  while (cleanups.length) await cleanups.pop()?.();
});

const pathOf = (c: Call) => new URL(c.url, 'http://localhost').pathname;

/** A status answer: a body or a network failure. */
type Answer = { body: unknown } | 'reject';

/** Lets promises resolve and React commit without a timer, for use under mocked timers. */
async function flush(): Promise<void> {
  for (let i = 0; i < 5; i++) {
    await act(async () => {
      await new Promise((r) => setImmediate(r));
    });
  }
}

/**
 * Renders ui with setTimeout mocked, so the component's 2 s reads run only
 * when the test advances the clock. render() settles on setTimeout(0),
 * which the mocked clock fires at tick(0).
 */
async function renderMocked(ui: ReactElement): Promise<Rendered> {
  mock.timers.enable({ apis: ['setTimeout'] });
  cleanups.push(() => mock.timers.reset());
  let out: Rendered | undefined;
  let failed: unknown;
  render(ui).then(
    (r) => (out = r),
    (e) => (failed = e),
  );
  while (!out && !failed) {
    mock.timers.tick(0);
    await new Promise((r) => setImmediate(r));
  }
  if (failed) throw failed;
  cleanups.push(out!.unmount);
  return out!;
}

/** Advances the mocked clock by ms and lets what it started finish. */
async function advance(ms: number): Promise<void> {
  mock.timers.tick(ms);
  await flush();
}

function stubStatus(answers: () => Answer) {
  const f = stubFetch((c) => {
    if (pathOf(c) !== '/api/auth/status') return undefined;
    const a = answers();
    if (a === 'reject') throw new TypeError('Failed to fetch');
    return json(200, a.body);
  });
  cleanups.push(f.restore);
  return { f, reads: () => f.calls.filter((c) => pathOf(c) === '/api/auth/status').length };
}

const textOf = (r: Rendered) => r.container.textContent ?? '';

describe('TC-1023-18 the restore waits on facts (F-1023-04)', () => {
  test('rejects and the pre-restart answer wait; ready:false is back; ready:true is restored, once', async () => {
    const script: Answer[] = [
      'reject',
      'reject',
      { body: { firstRun: true, ready: true } },
      { body: { firstRun: false, ready: false } },
      { body: { firstRun: false, ready: true } },
    ];
    let i = 0;
    const s = stubStatus(() => script[Math.min(i++, script.length - 1)]);
    let restored = 0;
    const r = await renderMocked(<RestoreWaiting onRestored={() => restored++} />);

    const waiting = () => {
      const t = textOf(r);
      assert.ok(t.includes(RESTORE_WAITING), t);
      assert.ok(t.includes(RESTORE_GUIDANCE), t);
      assert.ok(!t.includes('Rasputin is back'), t);
    };
    waiting();
    for (let n = 1; n <= 3; n++) {
      await advance(RESTORE_READ_MS);
      assert.equal(s.reads(), n);
      waiting();
    }
    assert.equal(
      RESTORE_GUIDANCE,
      "If Rasputin doesn't come back, restart the control plane; the restore applies on its next start. Nothing on the backup disk was changed.",
    );

    await advance(RESTORE_READ_MS);
    const back = Array.from(r.container.querySelectorAll('p')).map((p) => p.textContent ?? '');
    assert.ok(back.includes("Rasputin is back. Its sign-in isn't ready yet."), `${back}`);
    assert.equal(RESTORE_BACK, "Rasputin is back. Its sign-in isn't ready yet.");
    assert.ok(!/starting/i.test(textOf(r)), textOf(r));
    assert.ok(textOf(r).includes(RESTORE_GUIDANCE));
    assert.equal(restored, 0);

    await advance(RESTORE_READ_MS);
    assert.equal(restored, 1);
    await advance(10 * RESTORE_READ_MS);
    assert.equal(restored, 1, 'onRestored called again');
    assert.equal(s.reads(), 5, 'reads went on after the restored answer');
  });
});

describe('TC-1023-19 no deadline', () => {
  test('ten minutes of failed reads: still waiting, still reading', async () => {
    const s = stubStatus(() => 'reject');
    const r = await renderMocked(<RestoreWaiting onRestored={() => assert.fail('restored')} />);
    for (let m = 1; m <= 10; m++) {
      for (let k = 0; k < 60_000 / RESTORE_READ_MS; k++) await advance(RESTORE_READ_MS);
      const t = textOf(r);
      assert.ok(t.includes(RESTORE_GUIDANCE), `minute ${m}`);
      assert.ok(!/STILL WAITING|RELOAD|timeout|several minutes/i.test(t), `minute ${m}: ${t}`);
    }
    assert.equal(s.reads(), (10 * 60_000) / RESTORE_READ_MS);
  });

  test('the restore page carries no deadline', () => {
    const dir = join(__dirname, '..', '..', 'app', 'restore');
    for (const f of readdirSync(dir)) {
      const src = readFileSync(join(dir, f), 'utf8');
      assert.ok(!src.includes('RESTART_DEADLINE_MS'), f);
      assert.ok(!src.includes('restart-timeout'), f);
    }
  });
});

// TC-1023-20: the page's copy in every phase, through a real restore: the
// archive key is minted here, the disk's marker carries it, and the recovery
// code unlocks it in this test as it would in a browser.
describe('TC-1023-20 the restore copy', () => {
  test('the picker hint, RESTORED, SIGN IN to /login, and no passkey anywhere', async () => {
    const minted = await mintArchiveKey(new TextEncoder().encode('a test passphrase for the restore page'));
    const k = minted.archiveKey;
    const generation = {
      id: 'g1',
      createdAt: '2026-12-01T00:00:00Z',
      complete: true,
      keyId: k.keyId,
      clusterId: 'mu',
      manifestVersion: 1,
      archiveBytes: 1,
      identityEntries: 3,
      appVolumesPresent: [],
      appVolumesAbsent: [],
      restorable: true,
    };
    const candidates = {
      nodeId: 'cp-1',
      clusterId: 'mu',
      ts: '2026-12-12T00:00:00Z',
      candidates: [
        {
          nodeId: 'cp-1',
          devicePath: '/dev/sda',
          model: 'Backup disk',
          sizeBytes: 1e12,
          transport: 'usb',
          removable: true,
          marker: { markerVersion: 1, clusterId: 'mu', partUuid: 'p-1', keyId: k.keyId, keyAlg: k.alg, publicKey: k.publicKey, wrappedByPassphrase: k.wrappedByPassphrase, wrappedByRecoveryCode: k.wrappedByRecoveryCode },
          generations: [generation],
          restorable: true,
        },
      ],
    };
    const report = {
      id: 'r1',
      phase: 'identity',
      generationId: 'g1',
      generationCreatedAt: generation.createdAt,
      complete: true,
      manifestVersion: 1,
      partUuid: 'p-1',
      nodeId: 'cp-1',
      sealedDigest: 'd',
      sealedBytes: 1,
      restored: [],
      notRestored: [],
      appVolumesPresent: [],
      appVolumesAbsent: [],
    };
    let up = false;
    const f = stubFetch((c) => {
      const p = pathOf(c);
      if (p === '/api/restore/candidates') return json(200, candidates);
      if (p === '/api/restore' && c.method === 'POST') return json(202, { report, restarting: true, detail: '' });
      if (p === '/api/auth/status') return json(200, up ? { firstRun: false, ready: true } : { firstRun: true, ready: true });
      return undefined;
    });
    cleanups.push(f.restore);
    const replaced: string[] = [];
    const noop = () => {};
    const router = { back: noop, forward: noop, refresh: noop, push: noop, prefetch: noop, replace: (to: string) => replaced.push(to) } as unknown as AppRouterInstance;
    const r = await render(
      <AppRouterContext.Provider value={router}>
        <RestorePage />
      </AppRouterContext.Provider>,
    );
    cleanups.push(r.unmount);
    const seen: string[] = [];
    const look = () => {
      const t = textOf(r);
      seen.push(t);
      return t;
    };

    assert.ok(look().includes('accounts and their sign-in methods, node tokens, app declarations'), textOf(r));
    await click(button(r.container, 'RECOVERY CODE'));
    await type(r.container.querySelector('#restore-recovery-code') as HTMLInputElement, minted.recoveryCode);
    await click(button(r.container, 'RESTORE THIS GENERATION'));
    for (let n = 0; n < 200 && !textOf(r).includes('RESTORING'); n++) await settle();
    assert.ok(look().includes('RESTORING'), textOf(r));
    assert.ok(textOf(r).includes(RESTORE_GUIDANCE));

    up = true;
    await new Promise((res) => setTimeout(res, RESTORE_READ_MS + 200));
    await settle();
    const t = look();
    assert.ok(t.includes('RESTORED'), t);
    assert.ok(t.includes('your accounts and their sign-in methods are back'), t);
    assert.ok(t.includes('Sign in as you did before.'), t);
    await click(button(r.container, 'SIGN IN'));
    assert.deepEqual(replaced, ['/login']);
    for (const s of seen) assert.ok(!/passkey/i.test(s), s);
  });
});
