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

import { useState } from 'react';
import { ConfirmModal } from '../ConfirmModal';
import { Btn, DIM, Drawer, FG, Hint, tdStyle } from '../kit';
import { MONO } from '../ui-theme';
import { requestChange, type Group, type GroupApp, type PersonRow } from '../../lib/accounts';
import { ROLE_CHOICES, rowLabel } from './AccessChoices';
import { ChangeOutcome } from './ChangeOutcome';
import { afterOf, changeSentences, LAST_ADMIN, leavesNoAdmin, roleChanges, rolesByGroupOf, type GroupChange } from './roleSets';
import { useAccountChange, type AccountChange, type ChangeDeps, type Send } from './useAccountChange';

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

/** The preset roles a group can carry: an empty set is no role, so None is not one. */
const GROUP_ROLES = ROLE_CHOICES.filter((c) => c.value !== '');

function toggle(list: string[], v: string, on: boolean): string[] {
  return on ? [...new Set([...list, v])] : list.filter((x) => x !== v);
}

function RolesSection({ group, change, onSave }: { group: Group; change: AccountChange; onSave: (roles: string[]) => void }) {
  const [roles, setRoles] = useState<string[]>(group.roles ?? []);
  return (
    <section style={{ marginBottom: 16 }}>
      <p style={rowLabel}>ROLES</p>
      {GROUP_ROLES.map((c) => (
        <label key={c.value} style={boxStyle}>
          <input
            type="checkbox"
            aria-label={`Role ${c.label}`}
            checked={roles.includes(c.value)}
            onChange={(e) => setRoles((r) => toggle(r, c.value, e.target.checked))}
          />
          <span style={{ minWidth: 110 }}>{c.label}</span>
          <span style={noteStyle}>{c.note}</span>
        </label>
      ))}
      <Btn small disabled={change.busy} onClick={() => onSave([...roles].sort())}>
        SAVE ROLES
      </Btn>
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
  deps,
  onClose,
}: {
  group: Group;
  /** Every group, with its roles: the sets before and after come from them. */
  groups: readonly Group[];
  apps: readonly GroupApp[];
  people: PersonRow[];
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

  /** The change's role moves, or null when it would leave no administrator (shown inline). */
  const movesOf = (c: GroupChange): string[] | null => {
    setRefused(null);
    const changes = roleChanges(people, rolesByGroup, c);
    if (changes.length > 0 && leavesNoAdmin(people, afterOf(changes))) {
      setRefused(LAST_ADMIN);
      return null;
    }
    return changeSentences(changes);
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
        <RolesSection key={`roles/${(group.roles ?? []).join(',')}`} group={group} change={change} onSave={saveRoles} />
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
