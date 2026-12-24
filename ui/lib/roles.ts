// The roles' reads (geekdojo/geekdojo-brain#1290, capabilities.md §4.4):
// GET /api/roles, every role with what it carries, and GET
// /api/roles/operations, the tasks and the operations a role is made from.
// Both are accounts.read_roles. Changes to a role go through
// lib/accounts.ts, as every account change does. Types and fetches only.

import { jsonFetch } from './api';

/** An operation by its permanent number and name. */
export interface OperationRef {
  no: number;
  name: string;
}

/** One role as GET /api/roles answers it (authz.RoleView). */
export interface RoleView {
  id: string;
  name: string;
  description: string;
  builtIn: boolean;
  /** Only the operations it gives, in number order. */
  operations: OperationRef[];
}

/** One task and its display title (authz.TaskInfo). */
export interface TaskInfo {
  id: string;
  title: string;
}

/** One live operation (authz.OperationView). */
export interface OperationView {
  no: number;
  name: string;
  sentence: string;
  task: string;
  read: boolean;
  self: boolean;
  privileged: boolean;
  assignable: boolean;
}

/** GET /api/roles/operations. */
export interface OperationsRead {
  tasks: TaskInfo[];
  operations: OperationView[];
}

export async function getRoles(): Promise<RoleView[]> {
  return (await jsonFetch<{ roles: RoleView[] | null }>('/api/roles')).roles ?? [];
}

export async function getOperations(): Promise<OperationsRead> {
  const r = await jsonFetch<{ tasks: TaskInfo[] | null; operations: OperationView[] | null }>('/api/roles/operations');
  return { tasks: r.tasks ?? [], operations: r.operations ?? [] };
}
