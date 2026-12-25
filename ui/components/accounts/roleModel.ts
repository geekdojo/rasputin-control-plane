// The role editor's model (geekdojo/geekdojo-brain#1290, capabilities.md
// §4.1-4.4): the assignable operations by task, a task's tick state, what a
// set of roles gives, who holds a role, and the preview and up-front
// refusals the editor shows before it sends anything. Pure functions over
// the api's reads (GET /api/roles, /api/roles/operations and the people and
// groups); the api's guard stays the control. This file and TaskChecklist
// are the only ones that read an operation's task.

import type { Group, PersonRow } from '../../lib/accounts';
import type { OperationName } from '../../lib/operations.gen';
import type { OperationsRead, OperationView, RoleView, TaskInfo } from '../../lib/roles';
import { listWords, personName } from './state';

export { OWN_GAIN } from './roleSets';

/**
 * The operations that can give their holder any access (§1.5): each lets
 * its holder change who holds what, or reach a node or app as root.
 * apps.host carries the mark for its pairing with the app operations.
 * Display only: the mark is a warning, never a rule.
 */
export const ANY_ACCESS: readonly OperationName[] = [
  'accounts.set_roles',
  'accounts.set_groups',
  'accounts.set_group_role',
  'accounts.define_role',
  'accounts.edit_role',
  'accounts.reset_password',
  'console.set_root_password',
  'console.root_push',
  'enroll.set_operator_key',
  'bmc.sol',
  'apps.host',
];

export interface TaskGroup {
  task: TaskInfo;
  ops: OperationView[];
}

/** The assignable operations, grouped by task in the tasks' order; a task with none is left out. */
export function byTask(read: OperationsRead): TaskGroup[] {
  return read.tasks
    .map((task) => ({ task, ops: read.operations.filter((o) => o.assignable && o.task === task.id) }))
    .filter((g) => g.ops.length > 0);
}

export type TaskState = 'none' | 'some' | 'all';

/** Whether none, some or all of a task's operations are ticked. */
export function taskState(ops: readonly OperationView[], ticked: ReadonlySet<number>): TaskState {
  const n = ops.filter((o) => ticked.has(o.no)).length;
  return n === 0 ? 'none' : n === ops.length ? 'all' : 'some';
}

/** Ticks every operation of the task, or clears them all when all are ticked. */
export function toggleTask(ops: readonly OperationView[], ticked: ReadonlySet<number>): Set<number> {
  const out = new Set(ticked);
  const all = taskState(ops, ticked) === 'all';
  for (const o of ops) {
    if (all) out.delete(o.no);
    else out.add(o.no);
  }
  return out;
}

/**
 * The operation numbers the roles give, read through table: a role it
 * lacks gives none. override stands in for one role's operations (an
 * edit's after), so both sides of a comparison come from here over one
 * table.
 */
export function assignableOpsOf(
  roleIds: readonly string[],
  table: readonly RoleView[],
  override?: { id: string; ops: readonly number[] },
): Set<number> {
  const out = new Set<number>();
  for (const id of roleIds) {
    if (override && id === override.id) {
      for (const no of override.ops) out.add(no);
      continue;
    }
    for (const o of table.find((r) => r.id === id)?.operations ?? []) out.add(o.no);
  }
  return out;
}

/** Who holds a role: directly, through a group, or as a waiting designation. */
export interface Holders {
  people: PersonRow[];
  groups: Group[];
  designated: PersonRow[];
}

export function holdersOf(roleId: string, people: readonly PersonRow[], groups: readonly Group[]): Holders {
  return {
    people: people.filter((p) => (p.ownRoles ?? []).includes(roleId)),
    groups: groups.filter((g) => (g.roles ?? []).includes(roleId)),
    designated: people.filter((p) => (p.designated?.roles ?? []).includes(roleId)),
  };
}

export function heldByNobody(h: Holders): boolean {
  return h.people.length === 0 && h.groups.length === 0 && h.designated.length === 0;
}

/** role_held's sentence, naming the holders, as the api words it (accounts/rolecheck.go heldSentence). */
export const SENTENCE_ROLE_HELD = 'People or groups still hold this role, or are waiting to be given it. Remove it from them first.';

export function heldSentence(h: Holders): string {
  const names = [...new Set([...h.people, ...h.designated].map(personName))];
  for (const g of h.groups) names.push(`the ${g.name} group`);
  if (names.length === 0) return SENTENCE_ROLE_HELD;
  const one = names.length === 1;
  let s = `${listWords(names)} still ${one ? 'holds' : 'hold'} this role`;
  if (h.designated.length > 0) s += one ? ', or is waiting to be given it' : ', or are waiting to be given it';
  return `${s}. Remove it from them first.`;
}

/** The operations' words: at most 3, then "and N more". */
function opsWords(nos: readonly number[], ops: readonly OperationView[]): string {
  const words = nos.map((no) => ops.find((o) => o.no === no)?.sentence ?? `operation ${no}`);
  if (words.length <= 3) return listWords(words);
  return `${words.slice(0, 3).join(', ')} and ${words.length - 3} more`;
}

/** What one holder gains and loses when a role's operations become after. */
export interface HolderMove {
  person: PersonRow;
  gained: number[];
  lost: number[];
}

/**
 * Each holder of the role (directly or through a group) whose assignable
 * operations the edit changes: before and after both come from
 * assignableOpsOf over the same table, so an operation a holder keeps
 * through another role is neither gained nor lost, and no self operation
 * is ever named.
 */
export function holderMoves(roleId: string, after: readonly number[], table: readonly RoleView[], people: readonly PersonRow[]): HolderMove[] {
  const out: HolderMove[] = [];
  for (const p of people) {
    const held = p.effectiveRoles ?? [];
    if (!held.includes(roleId)) continue;
    const b = assignableOpsOf(held, table);
    const a = assignableOpsOf(held, table, { id: roleId, ops: after });
    const gained = [...a].filter((n) => !b.has(n)).sort((x, y) => x - y);
    const lost = [...b].filter((n) => !a.has(n)).sort((x, y) => x - y);
    if (gained.length || lost.length) out.push({ person: p, gained, lost });
  }
  return out;
}

/** The save preview's lines: "Maya Ross: gains restart a node." */
export function previewLines(moves: readonly HolderMove[], ops: readonly OperationView[]): string[] {
  return moves.map((m) => {
    const parts: string[] = [];
    if (m.gained.length) parts.push(`gains ${opsWords(m.gained, ops)}`);
    if (m.lost.length) parts.push(`loses ${opsWords(m.lost, ops)}`);
    return `${personName(m.person)}: ${parts.join('; ')}.`;
  });
}

/** The preview's sentence when a holder gains a privileged operation, which needs a fresh sign-in. */
export const SIGN_IN_AGAIN = "You'll sign in again to make this change.";

export function needsSignIn(moves: readonly HolderMove[], ops: readonly OperationView[]): boolean {
  return moves.some((m) => m.gained.some((no) => ops.find((o) => o.no === no)?.privileged));
}

/** Whether after holds an operation before lacks: own_gain's test (§4.2). */
export function ownGain(before: ReadonlySet<number>, after: ReadonlySet<number>): boolean {
  for (const no of after) if (!before.has(no)) return true;
  return false;
}

/** Whether the roles give any privileged operation; with no operations read, any role counts. */
export function anyPrivileged(roleIds: readonly string[], table: readonly RoleView[], ops: readonly OperationView[] | null): boolean {
  const nos = assignableOpsOf(roleIds, table);
  if (!ops) return nos.size > 0;
  return [...nos].some((no) => ops.find((o) => o.no === no)?.privileged);
}
