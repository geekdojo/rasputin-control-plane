'use client';

// ROLES (geekdojo/geekdojo-brain#1290, capabilities.md §4.4): every role
// from GET /api/roles, the built-in ones tagged "Built-in", each with its
// description, how many people hold it (directly or through a group), and
// its operations in words under their tasks. ADD ROLE and each role's row
// open the role drawer. A refused read, a degraded table among them, shows
// the api's sentence, no rows and no ADD ROLE. Until the people read lands,
// and while it fails, there is no ADD ROLE and no role drawer: the drawer
// decides DELETE, the save preview and the own-gain check from the people.

import { useMemo, useState } from 'react';
import { Btn, DIM, FG, Hint, PageBody, SectionLabel, tdStyle, thStyle } from '../kit';
import { readGroups, type GroupsRead } from '../../lib/accounts';
import { useRead } from '../../lib/accounts-defs';
import { useMe } from '../../lib/me-context';
import type { OperationsRead, RoleView } from '../../lib/roles';
import { go as goTo } from '../profile/PreUpdateSignIn';
import { ChangeOutcome } from './ChangeOutcome';
import { RoleDrawer } from './RoleDrawer';
import { byTask } from './roleModel';
import { READ_FAILED, useAccounts } from './useAccounts';
import { useAccountChange } from './useAccountChange';
import { DEFAULT_ROLES_DEPS, useRoles, type RolesDeps } from './useRoles';

export interface RolesTabDeps {
  roles: RolesDeps;
  readGroups: () => Promise<GroupsRead>;
  go: (next: string) => void;
}

const DEFAULT_DEPS: RolesTabDeps = { roles: DEFAULT_ROLES_DEPS, readGroups, go: goTo };

export const ROLES_LINE =
  "A person can do what any of their roles allows: their own role and the roles of every group they're in. Apps and devices access is separate from these roles, and household members hold no Rasputin role.";

export const BUILT_IN_TAG = 'Built-in';

/** The role's operations in words, under each task's title, in task order. */
function OperationsByTask({ role, ops }: { role: RoleView; ops: OperationsRead }) {
  const held = new Set(role.operations.map((o) => o.no));
  const groups = byTask(ops)
    .map((g) => ({ ...g, ops: g.ops.filter((o) => held.has(o.no)) }))
    .filter((g) => g.ops.length > 0);
  if (groups.length === 0) return <span style={{ color: DIM }}>None</span>;
  return (
    <>
      {groups.map((g) => (
        <div key={g.task.id} data-task={g.task.id} style={{ marginBottom: 4 }}>
          <div style={{ color: FG }}>{g.task.title}</div>
          {g.ops.map((o) => (
            <div key={o.no} style={{ color: DIM, fontSize: 10 }} data-operation={o.name}>
              {o.sentence}
            </div>
          ))}
        </div>
      ))}
    </>
  );
}

export function RolesTab({ deps = DEFAULT_DEPS }: { deps?: RolesTabDeps }) {
  const { people, follow, error: peopleError } = useAccounts();
  const roles = useRoles(people, deps.roles);
  const groupsRead = useRead(deps.readGroups, people, READ_FAILED);
  const groups = groupsRead.data?.groups ?? [];
  const changeDeps = useMemo(() => ({ follow, go: deps.go }), [follow, deps.go]);
  const change = useAccountChange(changeDeps);
  const me = useMe()?.sub ?? null;
  const [open, setOpen] = useState<{ id: string | null } | null>(null);
  const { table, ops } = roles;
  const error = roles.error ?? peopleError ?? groupsRead.error;
  const holderCount = (id: string) => (people ?? []).filter((p) => (p.effectiveRoles ?? []).includes(id)).length;
  const drawn = open && table ? (open.id === null ? null : (table.find((r) => r.id === open.id) ?? undefined)) : undefined;
  const peopleRead = people !== null;

  return (
    <PageBody>
      {error && <Hint warn>{error}</Hint>}
      <ChangeOutcome change={change} />
      <Hint style={{ margin: '0 0 12px' }}>{ROLES_LINE}</Hint>
      {table && ops && (
        <>
          <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
            <SectionLabel>ROLES ({table.length})</SectionLabel>
            {peopleRead && (
              <Btn small style={{ marginLeft: 'auto' }} onClick={() => setOpen({ id: null })}>
                ADD ROLE
              </Btn>
            )}
          </div>
          <table style={{ borderCollapse: 'collapse', width: '100%', marginTop: 8 }}>
            <thead>
              <tr>
                <th style={thStyle}>ROLE</th>
                <th style={thStyle}>HOLDERS</th>
                <th style={thStyle}>OPERATIONS</th>
              </tr>
            </thead>
            <tbody>
              {table.map((r) => (
                <tr key={r.id} data-role={r.id}>
                  <td style={tdStyle}>
                    {peopleRead ? (
                      <Btn small variant="ghost" onClick={() => setOpen({ id: r.id })}>
                        {r.name}
                      </Btn>
                    ) : (
                      <span style={{ color: FG }}>{r.name}</span>
                    )}
                    {r.builtIn && (
                      <span style={{ color: DIM, fontSize: 9, marginLeft: 6 }} data-built-in>
                        {BUILT_IN_TAG}
                      </span>
                    )}
                    {r.description && <div style={{ color: DIM, fontSize: 9 }}>{r.description}</div>}
                  </td>
                  <td style={tdStyle} data-holders>
                    {people ? holderCount(r.id) : '-'}
                  </td>
                  <td style={tdStyle}>
                    <OperationsByTask role={r} ops={ops} />
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </>
      )}
      {table && ops && people && drawn !== undefined && (
        <RoleDrawer
          key={drawn?.id ?? 'new'}
          role={drawn}
          table={table}
          ops={ops}
          people={people}
          groups={groups}
          me={me}
          deps={changeDeps}
          onClose={() => setOpen(null)}
        />
      )}
    </PageBody>
  );
}
