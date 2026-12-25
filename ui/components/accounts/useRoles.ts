'use client';

// The role table and the operations, read once per screen and again
// whenever key changes (the people the page read again: a fact, never a
// timer), and how the screen names a role (geekdojo/geekdojo-brain#1290).
// A refused read, a degraded table among them (503 roles_unavailable),
// leaves table null: every role surface then shows the read's sentence,
// offers no role and sends no role Job (ERR-CLOSED).

import { useMemo } from 'react';
import { useRead } from '../../lib/accounts-defs';
import { getOperations, getRoles, type OperationsRead, type RoleView } from '../../lib/roles';
import { REMOVED_ROLE, type RoleNamer } from './roleSets';
import { READ_FAILED } from './useAccounts';

export interface RolesDeps {
  getRoles: () => Promise<RoleView[]>;
  getOperations: () => Promise<OperationsRead>;
}

export const DEFAULT_ROLES_DEPS: RolesDeps = { getRoles, getOperations };

export interface Roles extends RoleNamer {
  /** Every role, or null while unread or refused. */
  table: RoleView[] | null;
  /** The tasks and operations, or null while unread or refused. */
  ops: OperationsRead | null;
  /** The roles read's sentence, else the operations read's. */
  error: string | null;
  /** The roles read's own sentence: what a screen without a table shows. */
  tableError: string | null;
}

/**
 * How a screen names and orders roles over table: a name the table holds;
 * "Removed role" for one a whole table lacks; the id itself while the
 * table can't be read, never a guess.
 */
export function namerOf(table: readonly RoleView[] | null): RoleNamer {
  return {
    nameOf: (id) => (table ? (table.find((r) => r.id === id)?.name ?? REMOVED_ROLE) : id),
    rank: (id) => {
      const i = table ? table.findIndex((r) => r.id === id) : -1;
      return i < 0 ? Number.MAX_SAFE_INTEGER : i;
    },
  };
}

export function useRoles(key: unknown, deps: RolesDeps = DEFAULT_ROLES_DEPS): Roles {
  const t = useRead(deps.getRoles, key, READ_FAILED);
  const o = useRead(deps.getOperations, key, READ_FAILED);
  const table = t.data;
  return useMemo(
    () => ({ table, ops: o.data, error: t.error ?? o.error, tableError: t.error, ...namerOf(table) }),
    [table, o.data, t.error, o.error],
  );
}
