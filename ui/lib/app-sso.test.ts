import assert from 'node:assert/strict';
import { test } from 'node:test';
import { ssoLanNote } from './app-sso';

// TC-1026-25: the drawer note for a LAN-exposed single-URL sign-in app, and
// nothing for any other app.
test('ssoLanNote names the private-network limit only for a LAN-exposed single-URL app', () => {
  assert.equal(
    ssoLanNote({ sso: { urls: 'single' }, exposeLan: true }),
    'People can sign in to this app only from your private network, because its sign-in uses its private-network address.',
  );
  assert.equal(ssoLanNote({ sso: { urls: 'request' }, exposeLan: true }), null);
  assert.equal(ssoLanNote({ sso: { urls: 'single' }, exposeLan: false }), null);
  assert.equal(ssoLanNote({ exposeLan: true }), null);
});
