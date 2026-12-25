// The DOM must exist before react-dom loads: keep this import first.
import { button, click, json, render, stubFetch, stubWebSocket, type Call } from './dom';
import assert from 'node:assert/strict';
import { existsSync } from 'node:fs';
import path from 'node:path';
import { afterEach, describe, test } from 'node:test';
import ProfilePage from '../app/(authed)/profile/page';
import { ACTIVITY_READ_FAILED, ActivityList, OUTSIDE_BY, OUTSIDE_EVENT, OUTSIDE_TITLE, type ActivityDeps } from '../components/accounts/ActivityList';
import { ACTIVITY_EMPTY, ActivityTab } from '../components/accounts/ActivityTab';
import { ACCOUNTS_TABS } from '../components/accounts/routes';
import { AccountScreen } from '../components/profile/AccountScreen';
import { ActivitySection, PROFILE_ACTIVITY_EMPTY } from '../components/profile/ActivitySection';
import { STATUS_COLOR } from '../components/ui-theme';
import { routeAllowed, routeNeed } from '../lib/access';
import { getActivity, type ActivityPage, type ActivityRecord } from '../lib/activity';
import { ApiError, errorSentence } from '../lib/api';
import { profileClient } from '../lib/profile';
import type { CurrentUser } from '../lib/auth';
import { MeContext } from '../lib/me-context';
import { assertAbsent } from './dom-assert';
import { UI_ROOT } from './forbidden-list';
import { opsNamed, VIEWER_OPS } from './me-fixtures';
import { ME_ACCOUNT, ME_PROFILE, pathOf, profileRoute } from './profile-fixtures';
import { spyNavigation } from './passkey-stub';

// geekdojo/geekdojo-brain#323: Accounts → ACTIVITY and Profile's ACTIVITY,
// TC-323-47 to TC-323-55. Every render and click goes through test/dom.ts,
// which runs the forbidden-words DOM scan.

const cleanups: Array<() => Promise<void> | void> = [];
afterEach(async () => {
  while (cleanups.length) await cleanups.pop()?.();
});

const AT = '2026-11-01T10:20:30Z';

function rec(id: string, over: Partial<ActivityRecord> = {}): ActivityRecord {
  return { seq: 1, id, at: AT, class: 'signin', outcome: 'succeeded', actor: 'acct-maya', subject: 'acct-maya', subjectName: 'Maya', ...over };
}

/** Deps answering pages in order, recording each call's arguments. */
function pages(...answers: Array<ActivityPage | Error>): { deps: ActivityDeps; calls: Array<[boolean, number | undefined]> } {
  const calls: Array<[boolean, number | undefined]> = [];
  let i = 0;
  return {
    calls,
    deps: {
      getActivity: (own, before) => {
        calls.push([own, before]);
        const a = answers[Math.min(i++, answers.length - 1)];
        return a instanceof Error ? Promise.reject(a) : Promise.resolve(a);
      },
    },
  };
}

async function mount(ui: React.ReactElement) {
  const r = await render(ui);
  cleanups.push(r.unmount);
  return r;
}

const rowsOf = (root: ParentNode) => Array.from(root.querySelectorAll('tbody tr')) as HTMLElement[];
const cell = (row: Element, name: string) => (row.querySelector(`[data-cell="${name}"]`)?.textContent ?? '').trim();
const heads = (root: ParentNode) => Array.from(root.querySelectorAll('thead th')).map((h) => h.textContent);

describe('getActivity', () => {
  test('TC-323-47: the routes, the answer, and a refusal sentence', async () => {
    const api = stubFetch((c: Call) => {
      if (c.url.includes('before=7')) return json(503, { error: 'The history cannot be read right now.', code: 'audit_unavailable' });
      if (c.url.includes('before=8')) return json(400, { error: 'Bad view.' });
      if (c.url.includes('before=9')) return json(403, { error: 'Not yours.' });
      return json(200, { records: [rec('a')], next: 5 });
    });
    cleanups.push(api.restore);
    const p = await getActivity(false);
    await getActivity(true);
    await getActivity(false, 42);
    assert.deepEqual(
      api.calls.map((c) => c.url),
      [
        '/api/audit-records?view=sessions&limit=50',
        '/api/me/audit-records?view=sessions&limit=50',
        '/api/audit-records?view=sessions&limit=50&before=42',
      ],
    );
    assert.equal(p.next, 5);
    assert.equal(p.records[0].id, 'a');
    for (const [before, sentence] of [
      [7, 'The history cannot be read right now.'],
      [8, 'Bad view.'],
      [9, 'Not yours.'],
    ] as const) {
      await assert.rejects(getActivity(false, before), (e: unknown) => {
        assert.ok(e instanceof ApiError);
        assert.equal(errorSentence(e, 'fallback'), sentence);
        return true;
      });
    }
  });
});

describe('ACTIVITY', () => {
  test("TC-323-49: each class's EVENT words in order, and the method words", async () => {
    const classes = [
      'signin',
      'signin-failed',
      'signout',
      'account-created',
      'credential-added',
      'credential-removed',
      'password-changed',
      'credential-failed',
      'account-locked',
      'session-ended',
      'identity-change',
    ];
    const records = classes.map((c, i) => rec(`r${i}`, { class: c, actor: c === 'identity-change' ? 'system' : 'acct-maya' }));
    const methods = ['passkey', 'security_key', 'authenticator_app', 'recovery_codes', 'password'];
    methods.forEach((m, i) => records.push(rec(`m${i}`, { class: 'credential-added', detail: { credentialType: m } })));
    records.push(rec('none', { class: 'credential-added' }));
    const { deps } = pages({ records });
    const r = await mount(<ActivityTab deps={deps} />);
    const rows = rowsOf(r.container);
    assert.deepEqual(
      rows.slice(0, 11).map((x) => x.querySelector('[data-event]')?.textContent),
      [
        'Signed in',
        'Sign-in failed',
        'Signed out',
        'Account created',
        'Added a sign-in method',
        'Removed a sign-in method',
        'Changed password',
        'Could not add a sign-in method',
        'Held after too many failed sign-ins',
        'Session ended',
        'Account changed',
      ],
    );
    assert.deepEqual(
      rows.slice(11, 16).map((x) => x.querySelector('[data-method]')?.textContent),
      [' · passkey', ' · security key', ' · authenticator app', ' · recovery codes', ' · password'],
    );
    assertAbsent(rows[16].querySelector('[data-method]'), 'a record with no credential type shows a method word');
  });

  test('TC-323-50: PERSON and BY, removed accounts, Rasputin, and the id fallback', async () => {
    const { deps } = pages({
      records: [
        rec('same'),
        rec('kim', { actor: 'acct-kim', actorName: 'Kim' }),
        rec('sys', { class: 'identity-change', actor: 'system' }),
        rec('gone', { actor: 'acct-old', actorRemoved: true }),
        rec('ids', { actor: 'acct-p', subject: 'acct-q', subjectName: undefined }),
      ],
    });
    const r = await mount(<ActivityTab deps={deps} />);
    const rows = rowsOf(r.container);
    assert.deepEqual(
      rows.map((x) => [cell(x, 'person'), cell(x, 'by')]),
      [
        ['Maya', ''],
        ['Maya', 'Kim'],
        ['Maya', 'Rasputin'],
        ['Maya', 'a removed account'],
        ['acct-q', 'acct-p'],
      ],
    );
  });

  test('TC-323-51: an identity-change with no actor reads as made outside Rasputin; one by system does not', async () => {
    const { deps } = pages({
      records: [
        rec('out', { class: 'identity-change', actor: '' }),
        rec('sys', { class: 'identity-change', actor: 'system' }),
      ],
    });
    const r = await mount(<ActivityTab deps={deps} />);
    const [out, sys] = rowsOf(r.container);
    assert.equal(out.querySelector('[data-event]')?.textContent, OUTSIDE_EVENT);
    assert.equal(OUTSIDE_EVENT, 'Changed outside Rasputin');
    assert.equal(cell(out, 'by'), OUTSIDE_BY);
    assert.equal(OUTSIDE_BY, 'not made by Rasputin');
    assert.equal(out.getAttribute('title'), OUTSIDE_TITLE);
    assert.equal(OUTSIDE_TITLE, 'No Rasputin action made this change. It was made directly in the sign-in service.');
    assert.equal((out.querySelector('[data-cell="event"]') as HTMLElement).style.color, STATUS_COLOR.warning);
    assert.equal(sys.querySelector('[data-event]')?.textContent, 'Account changed');
    assert.equal(sys.getAttribute('title'), null);
    assert.notEqual((sys.querySelector('[data-cell="event"]') as HTMLElement).style.color, STATUS_COLOR.warning);
  });

  test('TC-323-52: both empty states, and a refused read with and without a sentence', async () => {
    const empty = pages({ records: [] });
    const a = await mount(<ActivityTab deps={empty.deps} />);
    assert.equal((a.container.textContent ?? '').trim(), ACTIVITY_EMPTY);
    assert.equal(ACTIVITY_EMPTY, 'No sign-in activity yet.');
    const b = await mount(<ActivitySection deps={empty.deps} />);
    assert.ok((b.container.textContent ?? '').includes('No sign-in activity on your account yet.'));
    assert.equal(PROFILE_ACTIVITY_EMPTY, 'No sign-in activity on your account yet.');

    const sentence = 'The history cannot be read right now.';
    for (const [err, want] of [
      [new ApiError('x', 503, sentence), sentence],
      [new Error('network'), ACTIVITY_READ_FAILED],
    ] as const) {
      for (const ui of [<ActivityTab key="t" deps={pages(err).deps} />, <ActivitySection key="s" deps={pages(err).deps} />]) {
        const r = await mount(ui);
        assert.ok((r.container.textContent ?? '').includes(want), `shows ${want}`);
        assert.equal(rowsOf(r.container).length, 0);
      }
    }
  });

  test('TC-323-53: MORE reads before=next and appends; no next, no MORE; a failed MORE shows its sentence', async () => {
    const first = Array.from({ length: 50 }, (_, i) => rec(`a${i}`, { seq: 100 - i }));
    const second = [rec('b0', { seq: 40 }), rec('b1', { seq: 39 })];
    const { deps, calls } = pages({ records: first, next: 51 }, { records: second });
    const r = await mount(<ActivityTab deps={deps} />);
    assert.equal(rowsOf(r.container).length, 50);
    await click(button(r.container, 'MORE'));
    assert.deepEqual(calls, [
      [false, undefined],
      [false, 51],
    ]);
    const ids = rowsOf(r.container).map((x) => x.getAttribute('data-record'));
    assert.deepEqual(ids, [...first.map((x) => x.id), 'b0', 'b1']);
    assert.equal(new Set(ids).size, ids.length, 'a row is repeated');
    assertAbsent(r.container.querySelector('button'), 'MORE shown with no next');

    const failing = pages({ records: [rec('x')], next: 9 }, new ApiError('x', 503, 'The history cannot be read right now.'));
    const f = await mount(<ActivityTab deps={failing.deps} />);
    await click(button(f.container, 'MORE'));
    assert.ok((f.container.textContent ?? '').includes('The history cannot be read right now.'));
    assert.equal(rowsOf(f.container).length, 1);
  });

  test('F-323-20: every record that shares one ref is one line', async () => {
    const { deps } = pages(
      { records: [rec('j1', { class: 'identity-change', actor: 'acct-kim', ref: 'J' }), rec('j2', { class: 'identity-change', actor: 'acct-kim', ref: 'J' }), rec('u1'), rec('u2')], next: 3 },
      { records: [rec('j3', { class: 'identity-change', actor: 'acct-kim', ref: 'J' })] },
    );
    const r = await mount(<ActivityTab deps={deps} />);
    assert.deepEqual(rowsOf(r.container).map((x) => x.getAttribute('data-record')), ['j1', 'u1', 'u2']);
    await click(button(r.container, 'MORE'));
    assert.deepEqual(rowsOf(r.container).map((x) => x.getAttribute('data-record')), ['j1', 'u1', 'u2']);
  });

  test('TC-323-54: the columns, FROM, a blanked source, and TIME in local time', async () => {
    const records = [
      rec('h', { source: '192.0.2.10', sourceClass: 'home' }),
      rec('p', { source: '100.64.0.5', sourceClass: 'private' }),
      rec('c', { source: '127.0.0.1', sourceClass: 'control-plane' }),
      rec('blank', { actor: 'acct-kim', actorName: 'Kim' }),
    ];
    const tab = await mount(<ActivityTab deps={pages({ records }).deps} />);
    assert.deepEqual(heads(tab.container), ['TIME', 'EVENT', 'PERSON', 'BY', 'FROM']);
    const rows = rowsOf(tab.container);
    assert.deepEqual(
      rows.map((x) => cell(x, 'from')),
      ['home network 192.0.2.10', 'private network 100.64.0.5', 'this control plane 127.0.0.1', ''],
    );
    assert.equal(cell(rows[0], 'time'), new Date(AT).toLocaleString());
    const own = await mount(<ActivitySection deps={pages({ records }).deps} />);
    assert.deepEqual(heads(own.container), ['TIME', 'EVENT', 'BY', 'FROM']);
    assertAbsent(own.container.querySelector('[data-cell="person"]'));
  });
});

describe('placement', () => {
  test('TC-323-55: the tab, its page and gate; Profile reads its own after the sign-in sections; Your account reads none', async () => {
    const i = ACCOUNTS_TABS.findIndex((t) => t.label === 'ACTIVITY');
    assert.equal(ACCOUNTS_TABS[i].href, '/settings/accounts/activity');
    assert.equal(ACCOUNTS_TABS[i - 1].label, 'SIGN-IN POLICY');
    assert.ok(existsSync(path.join(UI_ROOT, 'app', '(authed)', 'settings', 'accounts', 'activity', 'page.tsx')));
    // TC-1290-22 moves the page's gate from accounts.read to its own read, audit.read.
    assert.equal(routeNeed('/settings/accounts/activity'), 'audit.read');
    const viewer = { ...ME_PROFILE, operations: VIEWER_OPS, session: 'console' } as unknown as CurrentUser;
    const admin = { ...ME_PROFILE, operations: [...VIEWER_OPS, ...opsNamed('accounts.read', 'audit.read')], session: 'console' } as unknown as CurrentUser;
    assert.equal(routeAllowed(viewer, '/settings/accounts/activity'), false);
    assert.equal(routeAllowed(admin, '/settings/accounts/activity'), true);

    const tab = pages({ records: [] });
    await mount(<ActivityTab deps={tab.deps} />);
    assert.deepEqual(tab.calls, [[false, undefined]]);

    const nav = spyNavigation();
    cleanups.push(nav.restore);
    const ws = stubWebSocket();
    cleanups.push(ws.restore);
    const api = stubFetch(profileRoute(undefined, undefined, (c) => (pathOf(c) === '/api/me/audit-records' ? json(200, { records: [] }) : undefined)));
    cleanups.push(api.restore);
    const p = await mount(
      <MeContext.Provider value={ME_PROFILE}>
        <ProfilePage />
      </MeContext.Provider>,
    );
    assert.ok(api.calls.some((c) => c.url === '/api/me/audit-records?view=sessions&limit=50'), 'Profile did not read its own activity');
    const labels = Array.from(p.container.querySelectorAll('[id]')).map((e) => e.id);
    const at = labels.indexOf('activity');
    assert.ok(at > 0, `no ACTIVITY section in ${labels}`);
    assert.ok(labels.indexOf('appearance') > at, 'ACTIVITY is not before APPEARANCE');
    assert.ok(labels.slice(0, at).length > 0, 'ACTIVITY is not after the sign-in sections');

    const before = api.calls.length;
    await mount(<AccountScreen returned={null} host="signin.ci.internal" deps={{ client: profileClient, getMe: async () => ME_ACCOUNT, go: () => {}, watch: () => () => {} }} />);
    assert.ok(
      api.calls.slice(before).every((c) => !c.url.includes('audit-records')),
      'Your account read the history',
    );
    assert.equal(document.getElementById('activity')?.closest('[data-account-screen]') ?? null, null);
  });
});

// Keep ActivityList exported for both views.
void ActivityList;
