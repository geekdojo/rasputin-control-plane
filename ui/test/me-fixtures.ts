// The me bodies GET /api/auth/me answers per role: the operation lists are
// authz.For's, generated into role-operations.gen.ts
// (geekdojo/geekdojo-brain#1022, #1285).

import type { OperationName } from '../lib/access';
import type { CurrentUser } from '../lib/auth';
import { OPERATIONS } from '../lib/operations.gen';
import { ADMIN_OPERATIONS, NONE_OPERATIONS, OPERATOR_OPERATIONS, VIEWER_OPERATIONS } from './role-operations.gen';

export type OperationRef = { no: number; name: string };

export const ADMIN_OPS: OperationRef[] = ADMIN_OPERATIONS;
export const OPERATOR_OPS: OperationRef[] = OPERATOR_OPERATIONS;
export const VIEWER_OPS: OperationRef[] = VIEWER_OPERATIONS;
/** No role's: the self task's operations alone. */
export const NONE_OPS: OperationRef[] = NONE_OPERATIONS;

/** The {no, name} entries for names, as me lists them: a crafted me's. */
export function opsNamed(...names: OperationName[]): OperationRef[] {
  return names.map((name) => ({ no: OPERATIONS[name].no, name }));
}

/** ops without the named operations. */
export function opsWithout(ops: readonly OperationRef[], ...names: OperationName[]): OperationRef[] {
  return ops.filter((o) => !(names as string[]).includes(o.name));
}

export const ME_ADMIN: CurrentUser = { sub: 's-admin', name: 'ada', roles: ['admin'], operations: ADMIN_OPS, roleNames: [{ id: 'admin', name: 'Administrator' }] };
export const ME_OPERATOR: CurrentUser = { sub: 's-op', name: 'otto', roles: ['operator'], operations: OPERATOR_OPS, roleNames: [{ id: 'operator', name: 'Operator' }] };
export const ME_VIEWER: CurrentUser = { sub: 's-viewer', name: 'vera', roles: ['viewer'], operations: VIEWER_OPS, roleNames: [{ id: 'viewer', name: 'Viewer' }] };
export const ME_NONE: CurrentUser = { sub: 's-none', name: 'nell', roles: [], operations: NONE_OPS, roleNames: [] };
