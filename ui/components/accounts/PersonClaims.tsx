'use client';

// A person's claim values in their drawer (geekdojo/geekdojo-brain#1021,
// ui.md §2.3): each custom claim and the value the person holds, with EDIT,
// which sends accounts.set_claims, the values beside the Job, never in its
// spec. Nobody edits their own claim, since an app may authorize on it: on
// your own drawer the section isn't drawn, and the api refuses it too.

import { useState } from 'react';
import { Btn, DIM, FG, Hint, Input } from '../kit';
import { MONO } from '../ui-theme';
import { requestChange, type PersonRow } from '../../lib/accounts';
import { getClaims, useRead, type ClaimRow, type Claims } from '../../lib/accounts-defs';
import { rowLabel } from './AccessChoices';
import { splitValues } from './ClaimDialog';
import { ChangeOutcome } from './ChangeOutcome';
import { READ_FAILED } from './useAccounts';
import { useAccountChange, type ChangeDeps } from './useAccountChange';

function ClaimValue({ claim, held, person, deps }: { claim: ClaimRow; held: string[]; person: PersonRow; deps: ChangeDeps }) {
  const change = useAccountChange(deps);
  const [editing, setEditing] = useState(false);
  const [text, setText] = useState(held.join(', '));
  return (
    <div data-person-claim={claim.name} style={{ marginBottom: 8, fontSize: 11, fontFamily: MONO }}>
      <ChangeOutcome change={change} />
      <div style={{ display: 'flex', gap: 12, alignItems: 'center' }}>
        <span style={{ color: DIM, minWidth: 120, fontSize: 9, letterSpacing: '0.1em' }}>{claim.name}</span>
        {!editing && <span style={{ color: FG }}>{held.length ? held.join(', ') : '-'}</span>}
        {editing && <Input aria-label={`Value of ${claim.name}`} value={text} onChange={(e) => setText(e.target.value)} />}
        {!editing && (
          <Btn small aria-label={`EDIT ${claim.name}`} onClick={() => setEditing(true)}>
            EDIT
          </Btn>
        )}
        {editing && (
          <Btn
            small
            variant="primary"
            disabled={change.busy}
            onClick={() =>
              change.run((token) =>
                requestChange(
                  { kind: 'accounts.set_claims', spec: { accountId: person.id }, value: JSON.stringify({ [claim.name]: splitValues(text) }) },
                  token,
                ),
              )
            }
          >
            SAVE
          </Btn>
        )}
      </div>
    </div>
  );
}

export function PersonClaims({
  person,
  own,
  deps,
  read = getClaims,
}: {
  person: PersonRow;
  /** The drawer is the signed-in person's own. */
  own: boolean;
  deps: ChangeDeps;
  read?: () => Promise<Claims>;
}) {
  const { data, error } = useRead(read, person, READ_FAILED);
  if (own) return null;
  return (
    <section style={{ margin: '16px 0' }}>
      <p style={rowLabel}>CLAIMS</p>
      {error && <Hint warn>{error}</Hint>}
      {data && data.claims.length === 0 && <Hint>No custom claims are defined.</Hint>}
      {data?.claims.map((c) => (
        <ClaimValue key={`${person.id}/${c.name}`} claim={c} held={data.held[person.id]?.[c.name] ?? []} person={person} deps={deps} />
      ))}
    </section>
  );
}
