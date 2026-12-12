'use client';

// The Accounts status strip (ui.md §2.1): the sign-in service's state, each
// door's host and state, the number of people, and the number waiting for
// access, read from GET /api/accounts/waiting (F-990-03). Every state is a
// word; the sign-in state's word is fixed copy (identityWord, F-1020-24).

import { StatusStrip, Tok } from '../kit';
import type { AccountsStatus } from '../../lib/accounts';
import { identityWord } from './state';

const DOOR_LABEL: Record<string, string> = { home: 'HOME', app: 'APPS' };

/** A door's state (up, down or unknown) as the strip reads it. */
function word(state: string): string {
  return state.replace(/-/g, ' ').toUpperCase();
}

export function AccountsStrip({
  status,
  people,
  waiting,
}: {
  status: AccountsStatus | null;
  people: number | null;
  waiting: number | null;
}) {
  return (
    <StatusStrip>
      {status && (
        <>
          <span>
            SIGN-IN <Tok>{identityWord(status.identity)}</Tok>
          </span>
          {status.doors.map((d) => (
            <span key={d.name}>
              {DOOR_LABEL[d.name] ?? word(d.name)} {d.host} <Tok>{word(d.state)}</Tok>
            </span>
          ))}
        </>
      )}
      {people !== null && <span>{people} PEOPLE</span>}
      {waiting !== null && <span>{waiting} WAITING</span>}
    </StatusStrip>
  );
}
