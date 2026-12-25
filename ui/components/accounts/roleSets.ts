// Roles from groups (geekdojo/geekdojo-brain#1197, identity-authz.md §3.5):
// a person holds the union of their own roles and every role their groups
// carry (D30). These pure functions work out each set, the words for it, and
// whose set a group change moves, so the drawers can confirm the change and
// refuse up front one that leaves no administrator. The api's guard stays the
// control; this is what the page shows before asking it. Since
// geekdojo/geekdojo-brain#1290 a person's own roles are a set and a role is
// named through the role table (useRoles' nameOf).

import type { Group, PersonRow } from '../../lib/accounts';
import { listWords, personName } from './state';

/** The guard's own sentence for a change that leaves no enabled administrator (roleguard.go). */
export const LAST_ADMIN = 'This would leave nobody with the Administrator role. Give it to someone else first.';

/** The guard's own_gain sentence (roleguard.go sentenceOwnGain). */
export const OWN_GAIN = "You can't give yourself access. Ask another administrator.";

/** A role a whole role table no longer holds. */
export const REMOVED_ROLE = 'Removed role';

/**
 * The built-in Administrator's fixed id. Read only by the last-administrator
 * rule (§5, row A22), which the api keys on the same id: never to decide
 * what a page shows.
 */
export const ADMINISTRATOR_ROLE_ID = 'admin';

/** How a page names and orders roles: the role table's (useRoles). */
export interface RoleNamer {
  /** The role's name, REMOVED_ROLE, or the id itself when the table could not be read. */
  nameOf: (id: string) => string;
  /** The role's place in the table's order; past the end for one it lacks. */
  rank: (id: string) => number;
}

/** The roles, each once, in the table's order, then by id. */
export function inRoleOrder(roles: readonly string[], namer: RoleNamer): string[] {
  return [...new Set(roles.filter(Boolean))].sort((a, b) => namer.rank(a) - namer.rank(b) || (a < b ? -1 : a > b ? 1 : 0));
}

/** "No role", or the roles' names in the table's order: "Operator and Helpers". */
export function rolesWords(roles: readonly string[], namer: RoleNamer): string {
  const set = inRoleOrder(roles, namer);
  return set.length ? listWords(set.map(namer.nameOf)) : 'No role';
}

/** Each group's roles, by group id. */
export function rolesByGroupOf(groups: readonly Group[]): Map<string, string[]> {
  return new Map(groups.map((g) => [g.id, g.roles ?? []]));
}

/** Every role held: the own roles and each group's, each once, sorted. A group not in rolesByGroup adds nothing. */
export function heldRoles(ownRoles: readonly string[], groupIds: readonly string[] | null, rolesByGroup: ReadonlyMap<string, readonly string[]>): string[] {
  const out = new Set<string>();
  for (const r of ownRoles) if (r) out.add(r);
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
 * after. Both come from heldRoles over each person's own roles and the same
 * groups, so the list is never a mix of two reads.
 */
export function roleChanges(people: readonly PersonRow[], rolesByGroup: ReadonlyMap<string, readonly string[]>, change: GroupChange): RoleChange[] {
  const rolesAfter = new Map(rolesByGroup);
  if (change.kind === 'roles') rolesAfter.set(change.groupId, change.roles);
  if (change.kind === 'delete') rolesAfter.delete(change.groupId);
  const out: RoleChange[] = [];
  for (const p of people) {
    const ids = p.groupIds ?? [];
    const idsAfter = change.kind === 'remove' && p.id === change.personId ? ids.filter((g) => g !== change.groupId) : ids;
    const before = heldRoles(p.ownRoles ?? [], ids, rolesByGroup);
    const after = heldRoles(p.ownRoles ?? [], idsAfter, rolesAfter);
    if (before.join('\n') !== after.join('\n')) out.push({ person: p, before, after });
  }
  return out;
}

/** One sentence per change: "Maya Ross: Operator → No role." */
export function changeSentences(changes: readonly RoleChange[], namer: RoleNamer): string[] {
  return changes.map((c) => `${personName(c.person)}: ${rolesWords(c.before, namer)} → ${rolesWords(c.after, namer)}.`);
}

/** "Their groups give them Operator (from Household admins).", or null when no group gives a role. */
export function groupsGiveLine(roleFrom: Record<string, string[]> | undefined | null, namer: RoleNamer): string | null {
  const roles = inRoleOrder(
    Object.keys(roleFrom ?? {}).filter((r) => (roleFrom?.[r] ?? []).length > 0),
    namer,
  );
  if (!roles.length) return null;
  return `Their groups give them ${listWords(roles.map((r) => `${namer.nameOf(r)} (from ${listWords(roleFrom?.[r] ?? [])})`))}.`;
}

/**
 * Whether no enabled person would hold the Administrator role: each
 * person's set is taken from after where it has one, else their
 * effectiveRoles.
 */
export function leavesNoAdmin(people: readonly PersonRow[], after: ReadonlyMap<string, readonly string[]>): boolean {
  return !people.some((p) => p.enabled && (after.get(p.id) ?? p.effectiveRoles ?? []).includes(ADMINISTRATOR_ROLE_ID));
}

/** A person's set once their own roles are ownRoles: those and every role their groups give. */
export function ownRolesAfter(person: PersonRow, ownRoles: readonly string[]): string[] {
  const out = new Set(Object.keys(person.roleFrom ?? {}).filter(Boolean));
  for (const r of ownRoles) if (r) out.add(r);
  return [...out].sort();
}

/** The after map of a list of changes, by person id. */
export function afterOf(changes: readonly RoleChange[]): Map<string, string[]> {
  return new Map(changes.map((c) => [c.person.id, c.after]));
}
