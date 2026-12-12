'use client';

// The Accounts status strip (ui.md §2.1): the sign-in service's state, each
// door's host and state, the number of people, and the number waiting for
// access, read from GET /api/accounts/waiting (F-990-03). Every state is a
// word.

import { StatusStrip, Tok } from '../kit';
import type { AccountsStatus } from '../../lib/accounts';

const DOOR_LABEL: Record<string, string> = { home: 'HOME', app: 'APPS' };

/** A state as the strip reads it: "database-down" reads DATABASE DOWN. */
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
            SIGN-IN <Tok>{word(status.identity)}</Tok>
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
