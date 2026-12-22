'use client';

// The sign-in activity table (geekdojo/geekdojo-brain#323), shared by
// Accounts → ACTIVITY (everyone's, iam) and Profile's ACTIVITY (your own):
// the audit record's session events in words, one line per history entry
// (every record that shares one ref is one line, AR §1), newest first, with
// MORE while older ones remain. A change Rasputin did not make reads as one,
// in the warning colour. A refused read shows the api's sentence and no
// rows.

import { useCallback, useState } from 'react';
import { Btn, Hint, tdStyle, thStyle } from '../kit';
import { STATUS_COLOR } from '../ui-theme';
import { errorSentence } from '../../lib/api';
import { getActivity, type ActivityPage, type ActivityRecord } from '../../lib/activity';
import { useRead } from '../../lib/accounts-defs';

export interface ActivityDeps {
  getActivity: (own: boolean, before?: number) => Promise<ActivityPage>;
}

export const DEFAULT_ACTIVITY_DEPS: ActivityDeps = { getActivity };

export const ACTIVITY_READ_FAILED = "Rasputin couldn't read the sign-in activity. Check the connection and try again.";

/** Each class's words, in the order the classes are listed. */
export const EVENT_WORDS: Record<string, string> = {
  signin: 'Signed in',
  'signin-failed': 'Sign-in failed',
  signout: 'Signed out',
  'account-created': 'Account created',
  'credential-added': 'Added a sign-in method',
  'credential-removed': 'Removed a sign-in method',
  'password-changed': 'Changed password',
  'credential-failed': 'Could not add a sign-in method',
  'account-locked': 'Held after too many failed sign-ins',
  'session-ended': 'Session ended',
  'identity-change': 'Account changed',
};

/** The five sign-in method kinds' words. */
export const METHOD_WORDS: Record<string, string> = {
  passkey: 'passkey',
  security_key: 'security key',
  authenticator_app: 'authenticator app',
  recovery_codes: 'recovery codes',
  password: 'password',
};

export const FROM_WORDS: Record<string, string> = {
  home: 'home network',
  private: 'private network',
  'control-plane': 'this control plane',
};

export const OUTSIDE_EVENT = 'Changed outside Rasputin';
export const OUTSIDE_BY = 'not made by Rasputin';
export const OUTSIDE_TITLE = 'No Rasputin action made this change. It was made directly in the sign-in service.';
export const REMOVED_ACCOUNT = 'a removed account';
export const SYSTEM_ACTOR = 'Rasputin';

/** A change Rasputin did not make: an identity-change with no actor. */
export function isOutside(r: ActivityRecord): boolean {
  return r.class === 'identity-change' && r.actor === '';
}

/** Who acted, when it was not the person the line is about. */
export function byWords(r: ActivityRecord): string {
  if (isOutside(r)) return OUTSIDE_BY;
  if (!r.actor || r.actor === r.subject) return '';
  if (r.actor === 'system') return SYSTEM_ACTOR;
  if (r.actorRemoved) return REMOVED_ACCOUNT;
  return r.actorName || r.actor;
}

/** Who the line is about. */
export function personWords(r: ActivityRecord): string {
  if (!r.subject) return '';
  if (r.subjectRemoved) return REMOVED_ACCOUNT;
  return r.subjectName || r.subject;
}

export function fromWords(r: ActivityRecord): string {
  if (!r.source) return '';
  const where = r.sourceClass ? FROM_WORDS[r.sourceClass] : undefined;
  return where ? `${where} ${r.source}` : r.source;
}

/** One line per ref, in order of first appearance; a record with no ref is its own line. */
export function entries(records: ActivityRecord[]): ActivityRecord[] {
  const seen = new Set<string>();
  const out: ActivityRecord[] = [];
  for (const r of records) {
    if (r.ref) {
      if (seen.has(r.ref)) continue;
      seen.add(r.ref);
    }
    out.push(r);
  }
  return out;
}

export function ActivityList({
  own,
  person,
  empty,
  deps = DEFAULT_ACTIVITY_DEPS,
}: {
  /** Read the caller's own records (the self route). */
  own: boolean;
  /** Show the PERSON column (everyone's view only). */
  person: boolean;
  /** The sentence an empty history reads. */
  empty: string;
  deps?: ActivityDeps;
}) {
  const read = useCallback(() => deps.getActivity(own), [deps, own]);
  const first = useRead(read, null, ACTIVITY_READ_FAILED);
  const [more, setMore] = useState<{ records: ActivityRecord[]; next?: number; error: string | null; reading: boolean }>({
    records: [],
    error: null,
    reading: false,
  });
  const next = more.records.length || more.error ? more.next : first.data?.next;
  const loadMore = useCallback(() => {
    if (!next) return;
    setMore((m) => ({ ...m, reading: true }));
    deps.getActivity(own, next).then(
      (p) => setMore((m) => ({ records: [...m.records, ...p.records], next: p.next, error: null, reading: false })),
      (e: unknown) => setMore((m) => ({ ...m, next, error: errorSentence(e, ACTIVITY_READ_FAILED), reading: false })),
    );
  }, [deps, own, next]);

  if (first.error) return <Hint warn>{first.error}</Hint>;
  if (!first.data) return null;
  const rows = entries([...first.data.records, ...more.records]);
  if (rows.length === 0) return <Hint>{empty}</Hint>;
  return (
    <>
      <table style={{ borderCollapse: 'collapse', width: '100%' }}>
        <thead>
          <tr>
            <th style={thStyle}>TIME</th>
            <th style={thStyle}>EVENT</th>
            {person && <th style={thStyle}>PERSON</th>}
            <th style={thStyle}>BY</th>
            <th style={thStyle}>FROM</th>
          </tr>
        </thead>
        <tbody>
          {rows.map((r) => {
            const outside = isOutside(r);
            const method = r.detail?.credentialType ? METHOD_WORDS[r.detail.credentialType] : undefined;
            return (
              <tr key={r.id} data-record={r.id} title={outside ? OUTSIDE_TITLE : undefined}>
                <td style={tdStyle} data-cell="time">
                  {new Date(r.at).toLocaleString()}
                </td>
                <td style={{ ...tdStyle, ...(outside ? { color: STATUS_COLOR.warning } : {}) }} data-cell="event">
                  <span data-event>{outside ? OUTSIDE_EVENT : (EVENT_WORDS[r.class] ?? r.class)}</span>
                  {method && <span data-method>{` · ${method}`}</span>}
                </td>
                {person && (
                  <td style={tdStyle} data-cell="person">
                    {personWords(r)}
                  </td>
                )}
                <td style={tdStyle} data-cell="by">
                  {byWords(r)}
                </td>
                <td style={tdStyle} data-cell="from">
                  {fromWords(r)}
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>
      {more.error && <Hint warn>{more.error}</Hint>}
      {next ? (
        <Btn small onClick={loadMore} disabled={more.reading} style={{ marginTop: 12 }}>
          MORE
        </Btn>
      ) : null}
    </>
  );
}
