'use client';

// WAITING FOR ACCESS (ui.md §2.1): the sign-ups with no grant yet, each with
// GIVE ACCESS and DECLINE (a 409 asks to confirm first).

import { Btn, FG, Hint, SectionLabel, tdStyle } from '../kit';
import { requestChange, type PersonRow } from '../../lib/accounts';
import type { AccountChange } from './useAccountChange';

export function WaitingList({
  waiting,
  onGiveAccess,
  change,
}: {
  waiting: PersonRow[];
  onGiveAccess: (p: PersonRow) => void;
  change: AccountChange;
}) {
  if (waiting.length === 0) return null;
  return (
    <section style={{ marginBottom: 20 }}>
      <SectionLabel>WAITING FOR ACCESS ({waiting.length})</SectionLabel>
      <Hint>New accounts can&apos;t use anything until you give them access.</Hint>
      <table style={{ borderCollapse: 'collapse', marginTop: 8 }}>
        <tbody>
          {waiting.map((p) => (
            <tr key={p.id} data-person={p.id}>
              <td style={tdStyle}>{p.username}</td>
              <td style={{ ...tdStyle, color: FG }}>{p.email}</td>
              <td style={tdStyle}>
                <Btn small variant="primary" onClick={() => onGiveAccess(p)}>
                  GIVE ACCESS…
                </Btn>
              </td>
              <td style={tdStyle}>
                <Btn
                  small
                  variant="danger"
                  disabled={change.busy}
                  onClick={() =>
                    change.run((token) => requestChange({ kind: 'accounts.decline', spec: { accountId: p.id } }, token))
                  }
                >
                  DECLINE…
                </Btn>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </section>
  );
}
