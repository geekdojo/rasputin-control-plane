'use client';

// GROUPS (geekdojo/geekdojo-brain#1021, ui.md §2.3): the flat groups, each
// with its roles, the apps that receive it (geekdojo/geekdojo-brain#1197) and
// how many people are in it (from the people's group ids), ADD GROUP
// (accounts.define_group), and the group's drawer on ?id=<group id>. The
// groups are read again whenever the people are, which useAccounts does on
// every /ws/accounts frame, on reconnect and when a followed Job ends. A
// line under the header says what a group's roles and apps do. Roles are
// named through the role table, read with the people (useRoles,
// geekdojo/geekdojo-brain#1290); the drawer's own-gain check reads the
// signed-in person from the layout's me.

import { usePathname, useRouter, useSearchParams } from 'next/navigation';
import { useMemo, useState } from 'react';
import { Btn, Hint, Input, PageBody, SectionLabel, tdStyle, thStyle } from '../kit';
import { readGroups, requestChange, type Group, type GroupApp, type GroupsRead } from '../../lib/accounts';
import { useRead } from '../../lib/accounts-defs';
import { useMe } from '../../lib/me-context';
import { go as goTo } from '../profile/PreUpdateSignIn';
import { ChangeOutcome } from './ChangeOutcome';
import { GroupDrawer } from './GroupDrawer';
import { rolesWords, type RoleNamer } from './roleSets';
import { READ_FAILED, useAccounts } from './useAccounts';
import { useAccountChange } from './useAccountChange';
import { DEFAULT_ROLES_DEPS, useRoles, type RolesDeps } from './useRoles';

export interface GroupsDeps {
  readGroups: () => Promise<GroupsRead>;
  go: (next: string) => void;
  /** The role reads; the api's by default. */
  roles?: RolesDeps;
}

const DEFAULT_DEPS: GroupsDeps = { readGroups, go: goTo, roles: DEFAULT_ROLES_DEPS };

export const GROUPS_LINE =
  'A group with roles and no apps works only in Rasputin. A group with apps and no roles is sent only to those apps. A group with both does both. A new group has neither.';

/** A group's ROLES cell: its roles in words, or "—" when it carries none. */
export function groupRolesCell(g: Group, namer: RoleNamer): string {
  return (g.roles ?? []).length ? rolesWords(g.roles ?? [], namer) : '—';
}

/** A group's APPS cell: the names of the apps that receive it, or "None". */
export function groupAppsCell(g: Group, apps: readonly GroupApp[]): string {
  const names = (g.clients ?? []).map((c) => apps.find((a) => a.clientId === c)?.name ?? c);
  return names.length ? names.join(', ') : 'None';
}

export function GroupsTab({ deps = DEFAULT_DEPS }: { deps?: GroupsDeps }) {
  const router = useRouter();
  const pathname = usePathname() ?? '';
  const openId = useSearchParams().get('id');
  const { people, follow, error: peopleError } = useAccounts();
  const read = useRead(deps.readGroups, people, READ_FAILED);
  const roles = useRoles(people, deps.roles);
  const me = useMe()?.sub ?? null;
  const groups = { data: read.data?.groups ?? null, error: read.error };
  const apps = read.data?.apps ?? [];
  const changeDeps = useMemo(() => ({ follow, go: deps.go }), [follow, deps.go]);
  const change = useAccountChange(changeDeps);
  const [name, setName] = useState('');

  const members = (id: string) => (people ?? []).filter((p) => (p.groupIds ?? []).includes(id));
  const open = (g: Group) => router.push(`${pathname}?id=${encodeURIComponent(g.id)}`);
  const close = () => router.replace(pathname);
  const error = groups.error ?? peopleError;
  const drawn = openId ? groups.data?.find((g) => g.id === openId) : undefined;

  return (
    <PageBody>
      {error && <Hint warn>{error}</Hint>}
      <ChangeOutcome change={change} />
      <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
        <SectionLabel>GROUPS{groups.data ? ` (${groups.data.length})` : ''}</SectionLabel>
        <Input aria-label="New group name" placeholder="group name" value={name} onChange={(e) => setName(e.target.value)} style={{ marginLeft: 'auto', width: 200 }} />
        <Btn
          small
          disabled={change.busy || !name.trim()}
          onClick={() => change.run((token) => requestChange({ kind: 'accounts.define_group', spec: { name: name.trim() } }, token))}
        >
          ADD GROUP
        </Btn>
      </div>
      <Hint style={{ margin: '0 0 12px' }}>{GROUPS_LINE}</Hint>
      {groups.data && people && (
        <table style={{ borderCollapse: 'collapse', width: '100%', marginTop: 8 }}>
          <thead>
            <tr>
              <th style={thStyle}>GROUP</th>
              <th style={thStyle}>ROLES</th>
              <th style={thStyle}>APPS</th>
              <th style={thStyle}>MEMBERS</th>
            </tr>
          </thead>
          <tbody>
            {groups.data.map((g) => (
              <tr key={g.id} data-group={g.id}>
                <td style={tdStyle}>
                  <Btn small variant="ghost" onClick={() => open(g)}>
                    {g.name}
                  </Btn>
                </td>
                <td style={tdStyle} data-roles>
                  {groupRolesCell(g, roles)}
                </td>
                <td style={tdStyle} data-apps>
                  {groupAppsCell(g, apps)}
                </td>
                <td style={tdStyle} data-members>
                  {members(g.id).length}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      {drawn && people && groups.data && (
        <GroupDrawer group={drawn} groups={groups.data} apps={apps} people={people} roles={roles} me={me} deps={changeDeps} onClose={close} />
      )}
    </PageBody>
  );
}
