'use client';

// A group's drawer (geekdojo/geekdojo-brain#1021, ui.md §2.3), opened on
// ?id=<group id>: its members by name, ADD and REMOVE for each person
// (accounts.set_groups with that person's whole set), and DELETE GROUP
// (accounts.delete_group). Deleting a group with members answers 409 with
// the server's sentence, which ConfirmModal shows; CONFIRM resends it with
// the state token.

import { Btn, Drawer, Hint, tdStyle } from '../kit';
import { MONO } from '../ui-theme';
import { requestChange, type Group, type PersonRow } from '../../lib/accounts';
import { rowLabel } from './AccessChoices';
import { ChangeOutcome } from './ChangeOutcome';
import { useAccountChange, type ChangeDeps } from './useAccountChange';

/** The person's whole set of groups with id in it, or without it. */
export function groupSet(p: PersonRow, id: string, member: boolean): string[] {
  const rest = (p.groupIds ?? []).filter((g) => g !== id);
  return member ? [...rest, id].sort() : rest;
}

const nameOf = (p: PersonRow) => p.displayName || p.username;

export function GroupDrawer({
  group,
  people,
  deps,
  onClose,
}: {
  group: Group;
  people: PersonRow[];
  deps: ChangeDeps;
  onClose: () => void;
}) {
  const change = useAccountChange(deps);
  const inGroup = (p: PersonRow) => (p.groupIds ?? []).includes(group.id);
  const members = people.filter(inGroup);
  const others = people.filter((p) => !inGroup(p) && !p.waiting);
  const setMember = (p: PersonRow, member: boolean) =>
    change.run((token) =>
      requestChange({ kind: 'accounts.set_groups', spec: { accountId: p.id, groupIds: groupSet(p, group.id, member) } }, token),
    );

  return (
    <Drawer title={group.name} onClose={onClose}>
      <div style={{ flex: 1, overflowY: 'auto', padding: '16px 20px', fontFamily: MONO }}>
        <ChangeOutcome change={change} />
        <p style={rowLabel}>MEMBERS ({members.length})</p>
        {members.length === 0 && <Hint>Nobody is in this group.</Hint>}
        <table style={{ borderCollapse: 'collapse', width: '100%' }}>
          <tbody>
            {members.map((p) => (
              <tr key={p.id} data-member={p.id}>
                <td style={tdStyle}>{nameOf(p)}</td>
                <td style={tdStyle}>
                  <Btn small aria-label={`REMOVE ${p.username}`} disabled={change.busy} onClick={() => setMember(p, false)}>
                    REMOVE
                  </Btn>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
        <p style={{ ...rowLabel, marginTop: 16 }}>ADD SOMEONE</p>
        <table style={{ borderCollapse: 'collapse', width: '100%' }}>
          <tbody>
            {others.map((p) => (
              <tr key={p.id} data-other={p.id}>
                <td style={tdStyle}>{nameOf(p)}</td>
                <td style={tdStyle}>
                  <Btn small aria-label={`ADD ${p.username}`} disabled={change.busy} onClick={() => setMember(p, true)}>
                    ADD
                  </Btn>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
        <div style={{ marginTop: 16 }}>
          <Btn
            small
            variant="danger"
            disabled={change.busy}
            onClick={() => change.run((token) => requestChange({ kind: 'accounts.delete_group', spec: { groupId: group.id } }, token))}
          >
            DELETE GROUP
          </Btn>
        </div>
      </div>
    </Drawer>
  );
}
