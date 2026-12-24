// Roles from groups (geekdojo/geekdojo-brain#1197, identity-authz.md §3.5):
// a person holds the union of their own role and every role their groups
// carry (D30). These pure functions work out each set, the words for it, and
// whose set a group change moves, so the drawers can confirm the change and
// refuse up front one that leaves no administrator. The api's guard stays the
// control; this is what the page shows before asking it.

import type { Group, PersonRow } from '../../lib/accounts';
import { ROLE_CHOICES } from './AccessChoices';
import { listWords, personName } from './state';

/** The guard's own sentence for a change that leaves no enabled administrator (roleguard.go). */
export const LAST_ADMIN = 'This would leave nobody with the Administrator role. Give it to someone else first.';

/** A role's label: its ROLE_CHOICES label, else the name itself. */
export function roleTitle(name: string): string {
  return ROLE_CHOICES.find((c) => c.value !== '' && c.value === name)?.label ?? name;
}

/** ROLE_CHOICES order, then any other role by name. */
function byRoleOrder(a: string, b: string): number {
  const rank = (r: string) => {
    const i = ROLE_CHOICES.findIndex((c) => c.value !== '' && c.value === r);
    return i < 0 ? ROLE_CHOICES.length : i;
  };
  return rank(a) - rank(b) || (a < b ? -1 : a > b ? 1 : 0);
}

/** "No role", or the roles' titles in ROLE_CHOICES order: "Viewer and Admin". */
export function rolesWords(roles: readonly string[]): string {
  const set = [...new Set(roles.filter(Boolean))].sort(byRoleOrder);
  return set.length ? listWords(set.map(roleTitle)) : 'No role';
}

/** Each group's roles, by group id. */
export function rolesByGroupOf(groups: readonly Group[]): Map<string, string[]> {
  return new Map(groups.map((g) => [g.id, g.roles ?? []]));
}

/** Every role held: the own role and each group's, each once, sorted. A group not in rolesByGroup adds nothing. */
export function heldRoles(ownRole: string, groupIds: readonly string[] | null, rolesByGroup: ReadonlyMap<string, readonly string[]>): string[] {
  const out = new Set<string>();
  if (ownRole) out.add(ownRole);
  for (const id of groupIds ?? []) for (const r of rolesByGroup.get(id) ?? []) if (r) out.add(r);
  return [...out].sort();
}

/** A change to a group that can move people's roles. */
export type GroupChange =
  | { kind: 'roles'; groupId: string; roles: string[] }
  | { kind: 'remove'; groupId: string; personId: string }
  | { kind: 'delete'; groupId: string };

export interface RoleChange {
  person: PersonRow;
  before: string[];
  after: string[];
}

/**
 * Each person whose set of roles the change moves, with the set before and
 * after. Both come from heldRoles over the same people and groups, so the
 * list is never a mix of two reads.
 */
export function roleChanges(people: readonly PersonRow[], rolesByGroup: ReadonlyMap<string, readonly string[]>, change: GroupChange): RoleChange[] {
  const rolesAfter = new Map(rolesByGroup);
  if (change.kind === 'roles') rolesAfter.set(change.groupId, change.roles);
  if (change.kind === 'delete') rolesAfter.delete(change.groupId);
  const out: RoleChange[] = [];
  for (const p of people) {
    const ids = p.groupIds ?? [];
    const idsAfter = change.kind === 'remove' && p.id === change.personId ? ids.filter((g) => g !== change.groupId) : ids;
    const before = heldRoles(p.ownRole, ids, rolesByGroup);
    const after = heldRoles(p.ownRole, idsAfter, rolesAfter);
    if (before.join('\n') !== after.join('\n')) out.push({ person: p, before, after });
  }
  return out;
}

/** One sentence per change: "Maya Ross: Operator → No role." */
export function changeSentences(changes: readonly RoleChange[]): string[] {
  return changes.map((c) => `${personName(c.person)}: ${rolesWords(c.before)} → ${rolesWords(c.after)}.`);
}

/** "Their groups give them Operator (from Household admins).", or null when no group gives a role. */
export function groupsGiveLine(roleFrom: Record<string, string[]> | undefined | null): string | null {
  const roles = Object.keys(roleFrom ?? {})
    .filter((r) => r && (roleFrom?.[r] ?? []).length > 0)
    .sort(byRoleOrder);
  if (!roles.length) return null;
  return `Their groups give them ${listWords(roles.map((r) => `${roleTitle(r)} (from ${listWords(roleFrom?.[r] ?? [])})`))}.`;
}

/**
 * Whether no enabled person would hold admin: each person's set is taken from
 * after where it has one, else their effectiveRoles.
 */
export function leavesNoAdmin(people: readonly PersonRow[], after: ReadonlyMap<string, readonly string[]>): boolean {
  return !people.some((p) => p.enabled && (after.get(p.id) ?? p.effectiveRoles ?? []).includes('admin'));
}

/** A person's set once their own role is newOwnRole: it and every role their groups give. */
export function ownRoleAfter(person: PersonRow, newOwnRole: string): string[] {
  const out = new Set(Object.keys(person.roleFrom ?? {}).filter(Boolean));
  if (newOwnRole) out.add(newOwnRole);
  return [...out].sort();
}

/** The after map of a list of changes, by person id. */
export function afterOf(changes: readonly RoleChange[]): Map<string, string[]> {
  return new Map(changes.map((c) => [c.person.id, c.after]));
}
