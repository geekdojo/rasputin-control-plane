'use client';

// A group's drawer (geekdojo/geekdojo-brain#1021, #1197, ui.md §2.3), opened
// on ?id=<group id>: its ROLES (accounts.set_group_role with the whole set),
// the APPS THAT RECEIVE THIS GROUP (accounts.set_group_apps with the whole
// list), its members by name, ADD and REMOVE for each person
// (accounts.set_groups with that person's whole set), and DELETE GROUP
// (accounts.delete_group).
//
// Saving ROLES, REMOVE and DELETE GROUP can change people's roles. Each
// first works out every person's set of roles before and after
// (roleSets.ts): a change that would leave no enabled administrator is
// refused here with the guard's sentence and nothing is sent; otherwise
// ROLES and REMOVE list whose roles change in a ConfirmModal before sending,
// and DELETE GROUP adds those lines to the api's own 409 confirmation.
//
// ROLES offers every role in the role table (geekdojo/geekdojo-brain#1290);
// a role a whole table no longer holds shows as "Removed role" and is never
// offered, and without a readable table there is no role to tick and no
// SAVE ROLES. A change that would give the signed-in person an operation
// they lack, through a group they are in or join, is refused up front with
// the guard's own_gain sentence.

import { useState } from 'react';
import { ConfirmModal } from '../ConfirmModal';
import { Btn, DIM, Drawer, FG, Hint, tdStyle } from '../kit';
import { MONO } from '../ui-theme';
import { requestChange, type Group, type GroupApp, type PersonRow } from '../../lib/accounts';
import { rowLabel } from './AccessChoices';
import { ChangeOutcome } from './ChangeOutcome';
import { assignableOpsOf, ownGain } from './roleModel';
import { afterOf, changeSentences, LAST_ADMIN, leavesNoAdmin, OWN_GAIN, REMOVED_ROLE, roleChanges, rolesByGroupOf, type GroupChange } from './roleSets';
import { useAccountChange, type AccountChange, type ChangeDeps, type Send } from './useAccountChange';
import type { Roles } from './useRoles';

/** The person's whole set of groups with id in it, or without it. */
export function groupSet(p: PersonRow, id: string, member: boolean): string[] {
  const rest = (p.groupIds ?? []).filter((g) => g !== id);
  return member ? [...rest, id].sort() : rest;
}

/** The note beside an app that takes a role, which no group can be chosen for. */
export const TAKES_ROLE_NOTE = 'Gets access from its role, not from group names.';
/** APPS THAT RECEIVE THIS GROUP when no listed app takes group names. */
export const NO_GROUP_APPS = 'No app can receive groups.';

const nameOf = (p: PersonRow) => p.displayName || p.username;
const noteStyle = { color: DIM, fontSize: 10, fontFamily: MONO, lineHeight: 1.5 } as const;
const boxStyle = { display: 'flex', gap: 8, alignItems: 'baseline', marginBottom: 4, color: FG, fontSize: 11, fontFamily: MONO } as const;

function toggle(list: string[], v: string, on: boolean): string[] {
  return on ? [...new Set([...list, v])] : list.filter((x) => x !== v);
}

function RolesSection({ group, read, change, onSave }: { group: Group; read: Roles; change: AccountChange; onSave: (roles: string[]) => void }) {
  const table = read.table;
  const [roles, setRoles] = useState<string[]>((group.roles ?? []).filter((id) => table?.some((r) => r.id === id)));
  const removed = table ? (group.roles ?? []).filter((id) => !table.some((r) => r.id === id)) : [];
  return (
    <section style={{ marginBottom: 16 }}>
      <p style={rowLabel}>ROLES</p>
      {!table ? (
        read.tableError && <Hint warn>{read.tableError}</Hint>
      ) : (
        <>
          {table.map((r) => (
            <label key={r.id} style={boxStyle}>
              <input
                type="checkbox"
                aria-label={`Role ${r.name}`}
                checked={roles.includes(r.id)}
                onChange={(e) => setRoles((x) => toggle(x, r.id, e.target.checked))}
              />
              <span style={{ minWidth: 110 }}>{r.name}</span>
              <span style={noteStyle}>{r.description}</span>
            </label>
          ))}
          {removed.map((id) => (
            <div key={id} style={boxStyle} data-removed-role>
              <span style={{ minWidth: 110 }}>{REMOVED_ROLE}</span>
            </div>
          ))}
          <Btn small disabled={change.busy} onClick={() => onSave([...roles].sort())}>
            SAVE ROLES
          </Btn>
        </>
      )}
    </section>
  );
}

function AppsSection({ group, apps, change }: { group: Group; apps: readonly GroupApp[]; change: AccountChange }) {
  const [clients, setClients] = useState<string[]>(group.clients ?? []);
  const choosable = apps.filter((a) => a.shape === 'groups');
  const roleShaped = apps.filter((a) => a.shape !== 'groups');
  return (
    <section style={{ marginBottom: 16 }}>
      <p style={rowLabel}>APPS THAT RECEIVE THIS GROUP</p>
      {choosable.map((a) => (
        <label key={a.clientId} style={boxStyle}>
          <input
            type="checkbox"
            aria-label={`App ${a.name}`}
            checked={clients.includes(a.clientId)}
            onChange={(e) => setClients((c) => toggle(c, a.clientId, e.target.checked))}
          />
          <span>{a.name}</span>
        </label>
      ))}
      {roleShaped.map((a) => (
        <div key={a.clientId} data-role-app={a.clientId} style={boxStyle}>
          <span style={{ minWidth: 110 }}>{a.name}</span>
          <span style={noteStyle}>{TAKES_ROLE_NOTE}</span>
        </div>
      ))}
      {choosable.length === 0 ? (
        <Hint>{NO_GROUP_APPS}</Hint>
      ) : (
        <Btn
          small
          disabled={change.busy}
          onClick={() =>
            change.run((token) =>
              requestChange({ kind: 'accounts.set_group_apps', spec: { groupId: group.id, clients: [...clients].sort() } }, token),
            )
          }
        >
          SAVE APPS
        </Btn>
      )}
    </section>
  );
}

export function GroupDrawer({
  group,
  groups,
  apps,
  people,
  roles: read,
  me,
  deps,
  onClose,
}: {
  group: Group;
  /** Every group, with its roles: the sets before and after come from them. */
  groups: readonly Group[];
  apps: readonly GroupApp[];
  people: PersonRow[];
  /** The role table and operations, read once for the screen. */
  roles: Roles;
  /** The signed-in person's account id. */
  me: string | null;
  deps: ChangeDeps;
  onClose: () => void;
}) {
  const change = useAccountChange(deps);
  const [refused, setRefused] = useState<string | null>(null);
  const [pending, setPending] = useState<{ lines: string[]; send: Send } | null>(null);
  const inGroup = (p: PersonRow) => (p.groupIds ?? []).includes(group.id);
  const members = people.filter(inGroup);
  const others = people.filter((p) => !inGroup(p) && !p.waiting);
  const rolesByGroup = rolesByGroupOf(groups);
  const actor = me ? people.find((p) => p.id === me) : undefined;

  /**
   * The change's role moves, or null when it would leave no administrator,
   * or give the signed-in person an operation they lack (shown inline).
   */
  const movesOf = (c: GroupChange): string[] | null => {
    setRefused(null);
    const changes = roleChanges(people, rolesByGroup, c);
    if (changes.length > 0 && leavesNoAdmin(people, afterOf(changes))) {
      setRefused(LAST_ADMIN);
      return null;
    }
    const mine = changes.find((x) => x.person.id === me);
    if (mine && read.table && ownGain(assignableOpsOf(mine.before, read.table), assignableOpsOf(mine.after, read.table))) {
      setRefused(OWN_GAIN);
      return null;
    }
    return changeSentences(changes, read);
  };
  /** Whether joining the group gives the signed-in person an operation their row lacks. */
  const joinGains = (p: PersonRow): boolean => {
    if (p.id !== me || !actor) return false;
    const held = new Set((actor.operations ?? []).map((o) => o.no));
    return (group.operations ?? []).some((o) => !held.has(o.no));
  };
  /** Sends at once when nobody's roles change, else after CONFIRM. */
  const confirmThen = (c: GroupChange, send: Send) => {
    const lines = movesOf(c);
    if (lines === null) return;
    if (lines.length === 0) void change.run(send);
    else setPending({ lines, send });
  };

  const saveRoles = (roles: string[]) =>
    confirmThen({ kind: 'roles', groupId: group.id, roles }, (token) =>
      requestChange({ kind: 'accounts.set_group_role', spec: { groupId: group.id, roles } }, token),
    );
  const setMember = (p: PersonRow, member: boolean) => {
    const send: Send = (token) =>
      requestChange({ kind: 'accounts.set_groups', spec: { accountId: p.id, groupIds: groupSet(p, group.id, member) } }, token);
    if (member) {
      setRefused(null);
      if (joinGains(p)) {
        setRefused(OWN_GAIN);
        return;
      }
      void change.run(send);
    } else confirmThen({ kind: 'remove', groupId: group.id, personId: p.id }, send);
  };
  const deleteGroup = () => {
    const lines = movesOf({ kind: 'delete', groupId: group.id });
    if (lines === null) return;
    // The api's own 409 sentence comes first, then whose roles change, in that one dialog.
    void change.run(async (token) => {
      const ans = await requestChange({ kind: 'accounts.delete_group', spec: { groupId: group.id } }, token);
      return ans.type === 'confirm' && lines.length ? { ...ans, sentence: [ans.sentence, ...lines].join(' ') } : ans;
    });
  };

  return (
    <Drawer title={group.name} onClose={onClose}>
      <div style={{ flex: 1, overflowY: 'auto', padding: '16px 20px', fontFamily: MONO }}>
        <ChangeOutcome change={change} />
        {refused && (
          <Hint warn style={{ margin: '8px 0' }}>
            {refused}
          </Hint>
        )}
        <RolesSection
          key={`roles/${(group.roles ?? []).join(',')}/${read.table ? 'read' : 'unread'}`}
          group={group}
          read={read}
          change={change}
          onSave={saveRoles}
        />
        <AppsSection key={`apps/${(group.clients ?? []).join(',')}`} group={group} apps={apps} change={change} />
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
          <Btn small variant="danger" disabled={change.busy} onClick={deleteGroup}>
            DELETE GROUP
          </Btn>
        </div>
      </div>
      {pending && (
        <ConfirmModal
          title="CONFIRM"
          message={pending.lines.join(' ')}
          confirmLabel="CONFIRM"
          onConfirm={() => void change.run(pending.send)}
          onCancel={() => setPending(null)}
        />
      )}
    </Drawer>
  );
}
