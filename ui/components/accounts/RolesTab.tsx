'use client';

// ROLES (geekdojo/geekdojo-brain#1021, ui.md §2.3): a read-only matrix of the
// console roles against the capabilities, as GET /api/accounts/roles derives
// it from the authorization rules, so a role or capability added there shows
// with no UI edit. A role's label and summary are the role choices GIVE
// ACCESS offers (ROLE_CHOICES), the one source (F-1021-01); the api's label
// stands in only for a role the UI has no choice for. A refused read shows
// the api's sentence and no rows.

import { Hint, PageBody, srOnly, tdStyle, thStyle } from '../kit';
import { DIM } from '../ui-theme';
import { getRoles, useRead, type RoleRow, type RoleTable } from '../../lib/accounts-defs';
import { ROLE_CHOICES } from './AccessChoices';
import { READ_FAILED } from './useAccounts';

export interface RolesDeps {
  getRoles: () => Promise<RoleTable>;
}

const DEFAULT_DEPS: RolesDeps = { getRoles };

/** The role's label and summary: the role choice's, or the api's label alone. */
export function roleWords(r: RoleRow): { label: string; note: string } {
  const c = ROLE_CHOICES.find((x) => x.value === r.name);
  return c ? { label: c.label, note: c.note } : { label: r.label, note: '' };
}

export const ROLES_LINE =
  "A person can do what any of their roles allows: their own role and the roles of every group they're in. Apps and devices access is separate from these roles, and household members hold no Rasputin role.";

export function RolesTab({ deps = DEFAULT_DEPS }: { deps?: RolesDeps }) {
  const { data, error } = useRead(deps.getRoles, null, READ_FAILED);
  return (
    <PageBody>
      {error && <Hint warn>{error}</Hint>}
      <Hint style={{ margin: '0 0 12px' }}>{ROLES_LINE}</Hint>
      {data && (
        <table style={{ borderCollapse: 'collapse', width: '100%' }}>
          <thead>
            <tr>
              <th style={thStyle}>ROLE</th>
              {data.capabilities.map((c) => (
                <th key={c.name} style={{ ...thStyle, textTransform: 'uppercase' }} data-capability={c.name}>
                  {c.label}
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {data.roles.map((r) => {
              const w = roleWords(r);
              return (
                <tr key={r.name} data-role={r.name}>
                  <td style={tdStyle}>
                    <div>{w.label}</div>
                    {w.note && <div style={{ color: DIM, fontSize: 9 }}>{w.note}</div>}
                  </td>
                  {data.capabilities.map((c) => {
                    const has = r.capabilities.includes(c.name);
                    return (
                      <td key={c.name} style={tdStyle} data-cell={`${r.name}:${c.name}`} data-has={has}>
                        {has ? 'YES' : '-'}
                        <span style={srOnly}>{has ? '' : ' no'}</span>
                      </td>
                    );
                  })}
                </tr>
              );
            })}
          </tbody>
        </table>
      )}
    </PageBody>
  );
}
