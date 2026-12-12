// TC-1019-11 (geekdojo/geekdojo-brain#1019): awaitJobOutcome waits on the
// job's own /ws/jobs events and the re-read on each open, never a timer.
import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { awaitJobOutcome, type JobOutcomeDeps } from './job-outcome';
import type { Job, JobEvent, JobStatus } from './types';

function job(status: JobStatus, id = 'j1'): Job {
  return { id, kind: 'bmc.configure', spec: null, status, createdBy: 'x', createdAt: '2026-12-12T00:00:00Z' };
}

/** A fake socket and job store the test drives by hand. */
function fakes(statuses: JobStatus[], opts: { failRead?: boolean } = {}) {
  let onEvent: ((ev: JobEvent) => void) | null = null;
  let onOpen: (() => void) | undefined;
  let closes = 0;
  let reads = 0;
  const deps: JobOutcomeDeps = {
    openJobsWS: (ev, open) => {
      onEvent = ev;
      onOpen = open;
      return () => {
        closes++;
      };
    },
    getJob: async (id) => {
      reads++;
      if (opts.failRead) throw new Error('read failed');
      return job(statuses[Math.min(reads - 1, statuses.length - 1)], id);
    },
  };
  return {
    deps,
    open: () => onOpen?.(),
    event: (type: string, jobId = 'j1') => onEvent?.({ type, jobId, ts: '' }),
    closes: () => closes,
    reads: () => reads,
  };
}

const flush = () => new Promise((r) => setImmediate(r));

describe('TC-1019-11 awaitJobOutcome', () => {
  test("resolves on its own job's succeeded event, and closes the socket", async () => {
    const f = fakes(['running', 'succeeded']);
    const p = awaitJobOutcome('j1', {}, f.deps);
    f.open();
    await flush();
    assert.equal(f.closes(), 0, 'still running after the read on open');
    f.event('succeeded');
    const j = await p;
    assert.equal(j.status, 'succeeded');
    assert.equal(f.closes(), 1);
    assert.equal(f.reads(), 2, 'one read on open, one on the terminal event');
  });

  test("resolves on its own job's failed event", async () => {
    const f = fakes(['running', 'failed']);
    const p = awaitJobOutcome('j1', {}, f.deps);
    f.open();
    await flush();
    f.event('failed');
    assert.equal((await p).status, 'failed');
    assert.equal(f.closes(), 1);
  });

  test('ignores events for other job ids, and non-terminal events', async () => {
    const f = fakes(['running', 'succeeded']);
    let settled = false;
    const p = awaitJobOutcome('j1', {}, f.deps).then((j) => {
      settled = true;
      return j;
    });
    f.open();
    await flush();
    f.event('succeeded', 'other');
    f.event('failed', 'other');
    f.event('step_succeeded');
    await flush();
    assert.equal(settled, false);
    assert.equal(f.reads(), 1, 'only the read on open');
    f.event('succeeded');
    assert.equal((await p).status, 'succeeded');
  });

  test('resolves from the read on open when the job already ended, including cancelled', async () => {
    for (const status of ['succeeded', 'failed', 'cancelled'] as JobStatus[]) {
      const f = fakes([status]);
      const p = awaitJobOutcome('j1', {}, f.deps);
      f.open();
      assert.equal((await p).status, status);
      assert.equal(f.closes(), 1, status);
      assert.equal(f.reads(), 1, status);
    }
  });

  test('reads again when a reconnect opens', async () => {
    const f = fakes(['running', 'succeeded']);
    const p = awaitJobOutcome('j1', {}, f.deps);
    f.open();
    await flush();
    f.open(); // the socket dropped and reconnected; the job ended in the gap
    assert.equal((await p).status, 'succeeded');
    assert.equal(f.reads(), 2);
  });

  test('an abort rejects with AbortError and closes the socket', async () => {
    const f = fakes(['running']);
    const ac = new AbortController();
    const p = awaitJobOutcome('j1', { signal: ac.signal }, f.deps);
    f.open();
    await flush();
    ac.abort();
    await assert.rejects(p, (e: Error) => e.name === 'AbortError');
    assert.equal(f.closes(), 1);
  });

  test('an already-aborted signal rejects without opening the socket', async () => {
    let opened = false;
    const ac = new AbortController();
    ac.abort();
    await assert.rejects(
      awaitJobOutcome('j1', { signal: ac.signal }, {
        openJobsWS: () => {
          opened = true;
          return () => {};
        },
        getJob: async () => job('running'),
      }),
      (e: Error) => e.name === 'AbortError',
    );
    assert.equal(opened, false);
  });

  test('a getJob rejection rejects, and closes the socket', async () => {
    const f = fakes(['running'], { failRead: true });
    const p = awaitJobOutcome('j1', {}, f.deps);
    f.open();
    await assert.rejects(p, /read failed/);
    assert.equal(f.closes(), 1);
  });
});
