// The DOM must exist before react-dom loads: keep this import first.
import { json, stubFetch } from './dom';
import assert from 'node:assert/strict';
import { afterEach, describe, test } from 'node:test';
import { listAlerts, listNodes } from '../lib/api';
import { ACCESS_REFUSED_EVENT, isSignedOutPage, reportStatus, SESSION_ENDED_EVENT, watchSessionEnd } from '../lib/session-end';

// F-1005-24 (geekdojo/geekdojo-brain#1005): a 401 from any api call on a
// signed-in page sends the person to /login, once; a 403 does not, and a
// signed-out page never navigates.

const cleanups: Array<() => void> = [];
afterEach(() => {
  while (cleanups.length) cleanups.pop()?.();
});

function watch(path: string) {
  const went: string[] = [];
  cleanups.push(watchSessionEnd(window, () => path, (to) => went.push(to)));
  return went;
}

function answer(status: number) {
  const api = stubFetch(() => json(status, { error: 'x', code: status === 403 ? 'route_not_permitted' : 'unauthenticated' }));
  cleanups.push(api.restore);
}

describe('F-1005-24 an ended session goes to /login', () => {
  test('a 401 on a signed-in page navigates to /login once', async () => {
    const went = watch('/');
    answer(401);
    await assert.rejects(listNodes());
    await assert.rejects(listAlerts());
    assert.deepEqual(went, ['/login']);
  });

  test('a 403 (a signed-in account lacking a role) does not navigate', async () => {
    const went = watch('/');
    answer(403);
    await assert.rejects(listNodes());
    assert.deepEqual(went, []);
  });

  test('a 401 on a signed-out page does not navigate', async () => {
    for (const path of ['/login', '/login/bridge', '/restore', '/repair', '/trust']) {
      const went = watch(path);
      answer(401);
      await assert.rejects(listNodes());
      assert.deepEqual(went, [], path);
    }
    assert.equal(isSignedOutPage('/settings'), false);
    assert.equal(isSignedOutPage('/loginx'), false);
  });

  test('after unsubscribing, a 401 navigates nowhere', async () => {
    const went: string[] = [];
    const stop = watchSessionEnd(window, () => '/', (to) => went.push(to));
    stop();
    answer(401);
    await assert.rejects(listNodes());
    assert.deepEqual(went, []);
  });
});

describe('TC-1022-17 reportStatus raises one event per status', () => {
  test('403 raises access-refused, 401 raises session-ended, and 200, 404 and 500 raise neither', () => {
    for (const [status, refused, ended] of [
      [403, 1, 0],
      [401, 0, 1],
      [200, 0, 0],
      [404, 0, 0],
      [500, 0, 0],
    ]) {
      const target = new EventTarget();
      const count = { refused: 0, ended: 0 };
      target.addEventListener(ACCESS_REFUSED_EVENT, () => count.refused++);
      target.addEventListener(SESSION_ENDED_EVENT, () => count.ended++);
      reportStatus(status, target);
      assert.deepEqual(count, { refused, ended }, `status ${status}`);
    }
  });
});
