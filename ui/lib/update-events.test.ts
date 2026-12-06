// TC-1008-31: a waiting event refetches the history and leaves "recent"
// alone; a committed event is added to "recent" and refetches, as before.

import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import type { UpdateChangeEvent } from './types';
import { handleUpdateEvent } from './update-events';

function sinks() {
  const recent: UpdateChangeEvent[] = [];
  let fetches = 0;
  return {
    recent,
    fetches: () => fetches,
    sinks: {
      addRecent: (ev: UpdateChangeEvent) => {
        recent.unshift(ev);
      },
      refetchHistory: () => {
        fetches++;
      },
    },
  };
}

const base = { nodeId: 'cp', jobId: 'j1', bundleId: 'sha', ts: '2026-12-06T12:00:00Z' };

describe('handleUpdateEvent', () => {
  test('a waiting event refetches the history and stays out of recent', () => {
    const s = sinks();
    const ev: UpdateChangeEvent = {
      ...base,
      change: 'waiting',
      reason: 'Sign-in is starting up. The update has waited 3 min so far, and commits once sign-in is ready.',
    };
    handleUpdateEvent(ev, s.sinks);
    handleUpdateEvent({ ...ev, reason: ev.reason?.replace('3 min', '4 min') }, s.sinks);
    assert.equal(s.fetches(), 2);
    assert.deepEqual(s.recent, []);
  });

  test('a committed event is added to recent and refetches', () => {
    const s = sinks();
    const ev: UpdateChangeEvent = { ...base, change: 'committed' };
    handleUpdateEvent(ev, s.sinks);
    assert.equal(s.fetches(), 1);
    assert.deepEqual(s.recent, [ev]);
  });
});
