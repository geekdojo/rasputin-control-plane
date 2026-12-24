'use client';

// The person drawer (ui.md §2.2), opened on ?id=<opaque id>: the account's
// facts, change access, CONFIRM EMAIL, CHANGE EMAIL, RESET PASSWORD, REMOVE
// SECOND STEPS, UNLOCK, SIGN OUT EVERYWHERE, DISABLE or ENABLE, and DELETE.
// Each is a Job, or a fresh sign-in first; the destructive ones answer 409
// with a consequence sentence to confirm. RASPUTIN ROLES is the person's own
// roles, a set (geekdojo/geekdojo-brain#1290); in one's own drawer a role can
// be cleared, not ticked. Under it the drawer says which roles their groups
// give them, and refuses up front a set that would leave no enabled
// administrator. GROUPS lists their groups with each group's roles
// (geekdojo/geekdojo-brain#1197). While RADIUS is enabled,
// NETWORK shows their network access and credentials
// (geekdojo/geekdojo-brain#1047).

import { useState, type ReactNode } from 'react';
import { Btn, DIM, Drawer, FG, Hint, Input, tdStyle } from '../kit';
import { MONO } from '../ui-theme';
import { requestChange, requestChanges, resetPassword, type Change, type Group, type PersonRow } from '../../lib/accounts';
import { AccessChoices, rowLabel } from './AccessChoices';
import { ChangeOutcome } from './ChangeOutcome';
import { PersonClaims } from './PersonClaims';
import { PersonDevices } from './PersonDevices';
import { groupsGiveLine, LAST_ADMIN, leavesNoAdmin, ownRolesAfter, rolesWords, type RoleNamer } from './roleSets';
import { appsWord, lastSignInWords, personState, signInWords } from './state';
import type { Roles } from './useRoles';
import { useAccountChange, type AccountChange, type ChangeDeps } from './useAccountChange';
import { PersonNetwork } from './PersonNetwork';

/** The person's own roles a whole table holds: what the drawer offers and compares against. */
export function ownRolesIn(p: PersonRow, table: readonly { id: string }[] | null): string[] {
  return table ? (p.ownRoles ?? []).filter((id) => table.some((r) => r.id === id)).sort() : [];
}

/**
 * The changes SAVE ACCESS sends: only what differs from the person's
 * access. set_roles carries the whole own set, sorted, and goes only when
 * the set changed and the role table was read whole (roles is then
 * non-null); without a table no role change is sent (ERR-CLOSED).
 */
export function accessChanges(p: PersonRow, apps: string, roles: readonly string[] | null, before: readonly string[] = []): Change[] {
  const out: Change[] = [];
  if (apps !== p.appAccess) {
    out.push(
      apps
        ? { kind: 'accounts.grant_access', spec: { accountId: p.id, level: apps } }
        : { kind: 'accounts.revoke_access', spec: { accountId: p.id } },
    );
  }
  const set = roles ? [...new Set(roles)].sort() : null;
  if (set && set.join('\n') !== [...before].sort().join('\n')) out.push({ kind: 'accounts.set_roles', spec: { accountId: p.id, roles: set } });
  return out;
}

const SECOND_STEPS = ['passkey', 'otp', 'recovery_codes'];

export function Fact({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div style={{ display: 'flex', gap: 12, marginBottom: 6, fontSize: 11, fontFamily: MONO }}>
      <span style={{ color: DIM, minWidth: 120, fontSize: 9, letterSpacing: '0.1em' }}>{label}</span>
      <span style={{ color: FG }}>{children}</span>
    </div>
  );
}

const noteStyle = { color: DIM, fontSize: 10, fontFamily: MONO, lineHeight: 1.5, margin: '0 0 12px' } as const;

function AccessBlock({
  person,
  people,
  change,
  roles: read,
  own,
}: {
  person: PersonRow;
  people: readonly PersonRow[];
  change: AccountChange;
  roles: Roles;
  own: boolean;
}) {
  const before = ownRolesIn(person, read.table);
  const [apps, setApps] = useState(person.appAccess);
  const [roles, setRoles] = useState<string[]>(before);
  const changes = accessChanges(person, apps, read.table ? roles : null, before);
  const roleChanged = changes.some((c) => c.kind === 'accounts.set_roles');
  const noAdmin = roleChanged && leavesNoAdmin(people, new Map([[person.id, ownRolesAfter(person, roles)]]));
  const fromGroups = groupsGiveLine(person.roleFrom, read);
  const note = (
    <>
      {fromGroups && (
        <p style={noteStyle} data-role-from>
          {fromGroups}
        </p>
      )}
      {noAdmin && (
        <Hint warn style={{ margin: '0 0 12px' }}>
          {LAST_ADMIN}
        </Hint>
      )}
    </>
  );
  return (
    <section style={{ margin: '16px 0' }}>
      <p style={rowLabel}>ACCESS</p>
      <AccessChoices person={person} apps={apps} onApps={setApps} roles={roles} onRoles={setRoles} read={read} own={own} held={before} roleNote={note} />
      <Btn
        variant="primary"
        small
        disabled={change.busy || changes.length === 0 || noAdmin}
        onClick={() => change.run((token) => requestChanges(changes, token))}
      >
        SAVE ACCESS
      </Btn>
    </section>
  );
}

/** GROUPS: the person's groups, each with its roles, or the groups read's sentence. */
function PersonGroups({ person, groups, namer }: { person: PersonRow; groups: { data: Group[] | null; error: string | null }; namer: RoleNamer }) {
  const ids = person.groupIds ?? [];
  return (
    <section style={{ margin: '16px 0' }} data-person-groups>
      <p style={rowLabel}>GROUPS</p>
      {groups.error ? (
        <Hint warn>{groups.error}</Hint>
      ) : ids.length === 0 ? (
        <Hint>Not in any group.</Hint>
      ) : (
        groups.data && (
          <table style={{ borderCollapse: 'collapse', width: '100%' }}>
            <tbody>
              {ids.map((id) => {
                const g = groups.data?.find((x) => x.id === id);
                return (
                  g && (
                    <tr key={id} data-person-group={id}>
                      <td style={tdStyle}>{g.name}</td>
                      <td style={tdStyle}>{rolesWords(g.roles ?? [], namer)}</td>
                    </tr>
                  )
                );
              })}
            </tbody>
          </table>
        )
      )}
    </section>
  );
}

export function PersonDrawer({
  person,
  people,
  groups,
  me,
  roles,
  deps,
  onClose,
}: {
  person: PersonRow;
  /** Every person: whether a change leaves an administrator is read from them. */
  people: readonly PersonRow[];
  /** The groups read, for GROUPS. */
  groups: { data: Group[] | null; error: string | null };
  /** The signed-in person's account id. */
  me: string | null;
  /** The role table and operations, read once for the screen. */
  roles: Roles;
  deps: ChangeDeps;
  onClose: () => void;
}) {
  const change = useAccountChange(deps);
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const id = person.id;
  const own = me === id;
  const one = (kind: string) => () => change.run((token) => requestChange({ kind, spec: { accountId: id } }, token));
  const state = personState(person);

  return (
    <Drawer title={person.username} onClose={onClose}>
      <div style={{ flex: 1, overflowY: 'auto', padding: '16px 20px', fontFamily: MONO }}>
        <ChangeOutcome change={change} />
        <Fact label="SIGN-IN NAME">{person.username}</Fact>
        <Fact label="NAME">{person.displayName || '-'}</Fact>
        <Fact label="EMAIL">
          {person.email || '-'}
          {person.email ? (person.emailConfirmed ? ' (CONFIRMED)' : ' (NOT CONFIRMED)') : ''}
        </Fact>
        <Fact label="STATE">{state}</Fact>
        {person.designated && (
          <Fact label="STARTS AT NEXT SIGN-IN">
            {[
              (person.designated.roles ?? []).length > 0 && rolesWords(person.designated.roles ?? [], roles),
              person.designated.appAccess && `APPS ${appsWord(person.designated.appAccess)}`,
            ]
              .filter(Boolean)
              .join(', ') || '-'}
          </Fact>
        )}
        <Fact label="SIGN-IN">{signInWords(person.signIn)}</Fact>
        {person.codes && (
          <Fact label="RECOVERY CODES">
            {person.codes.remaining} of {person.codes.total} left
          </Fact>
        )}
        <Fact label="LAST SIGN-IN">{lastSignInWords(person.lastSignIn)}</Fact>

        <AccessBlock
          key={`${person.appAccess}/${(person.ownRoles ?? []).join(',')}/${roles.table ? 'read' : 'unread'}`}
          person={person}
          people={people}
          change={change}
          roles={roles}
          own={own}
        />
        <PersonGroups person={person} groups={groups} namer={roles} />
        <PersonClaims person={person} own={own} deps={deps} />
        <PersonNetwork id={id} own={own} change={change} />
        <PersonDevices person={person} deps={deps} />

        <section style={{ margin: '16px 0' }}>
          <p style={rowLabel}>EMAIL</p>
          {person.email && !person.emailConfirmed && (
            <div style={{ marginBottom: 8 }}>
              <Btn small disabled={change.busy} onClick={one('accounts.confirm_email')}>
                THIS EMAIL ADDRESS IS THEIRS
              </Btn>
            </div>
          )}
          <div style={{ display: 'flex', gap: 8 }}>
            <Input aria-label="New email address" type="email" value={email} onChange={(e) => setEmail(e.target.value)} />
            <Btn
              small
              disabled={change.busy || !email.trim()}
              onClick={() =>
                change.run((token) => requestChange({ kind: 'accounts.set_email', spec: { accountId: id }, value: email.trim() }, token))
              }
            >
              CHANGE EMAIL
            </Btn>
          </div>
        </section>

        <section style={{ margin: '16px 0' }}>
          <p style={rowLabel}>PASSWORD</p>
          <div style={{ display: 'flex', gap: 8 }}>
            <Input
              aria-label="Temporary password"
              type="password"
              autoComplete="new-password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
            />
            <Btn
              small
              disabled={change.busy || !password}
              onClick={() => {
                const typed = password;
                setPassword('');
                void change.run((token) => resetPassword(id, typed, token));
              }}
            >
              RESET PASSWORD
            </Btn>
          </div>
        </section>

        <section style={{ margin: '16px 0', display: 'flex', flexWrap: 'wrap', gap: 8 }}>
          {person.locked && (
            <Btn small disabled={change.busy} onClick={one('accounts.unlock')}>
              UNLOCK
            </Btn>
          )}
          {(person.signIn ?? []).some((k) => SECOND_STEPS.includes(k)) && (
            <Btn small disabled={change.busy} onClick={one('accounts.remove_second_steps')}>
              REMOVE SECOND STEPS
            </Btn>
          )}
          <Btn small disabled={change.busy} onClick={one('accounts.sign_out')}>
            SIGN OUT EVERYWHERE
          </Btn>
          {person.enabled ? (
            <Btn small variant="danger" disabled={change.busy} onClick={one('accounts.disable')}>
              DISABLE
            </Btn>
          ) : (
            <Btn small disabled={change.busy} onClick={one('accounts.enable')}>
              ENABLE
            </Btn>
          )}
          <Btn small variant="danger" disabled={change.busy} onClick={one('accounts.delete')}>
            DELETE
          </Btn>
        </section>
      </div>
    </Drawer>
  );
}
