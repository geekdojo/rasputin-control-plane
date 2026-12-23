// The network grants a person can be given (geekdojo/geekdojo-brain#1047,
// radius.md §20): the one table mapping each grant name the api stores to
// the choice the console shows. Nothing else in the UI names a grant
// (SEC-CAPABILITY); what a person may then do is decided by the api.
//
// Gear access is None or Read-only. There is no administrator choice: the
// api refuses gear-admin until it has a second step of its own (#1048).

/** The grant that puts a person's devices on the network. */
export const JOIN_GRANT = 'join';
export const JOIN_LABEL = 'Join the network';

/** The gear-access choices, by the grant each stores; '' is none. */
export const GEAR_CHOICES: ReadonlyArray<{ grant: string; label: string }> = [
  { grant: '', label: 'None' },
  { grant: 'gear-read', label: 'Read-only' },
];

/** What GIVE ACCESS starts with while RADIUS is on: join, and no gear access. */
export const DEFAULT_NETWORK_CHOICE: NetworkChoice = { join: true, gear: '' };

export interface NetworkChoice {
  join: boolean;
  /** One of GEAR_CHOICES' grants. */
  gear: string;
}

/** The grants a choice stores, join first. */
export function grantsOf(c: NetworkChoice): string[] {
  return [...(c.join ? [JOIN_GRANT] : []), ...(c.gear ? [c.gear] : [])];
}

/** The choice held grants show: a grant with no choice here is not shown. */
export function choiceOf(grants: readonly string[]): NetworkChoice {
  const gear = GEAR_CHOICES.find((g) => g.grant && grants.includes(g.grant))?.grant ?? '';
  return { join: grants.includes(JOIN_GRANT), gear };
}

/** The held grants in words, for a drawer that can't change them. */
export function grantWords(grants: readonly string[]): string {
  const c = choiceOf(grants);
  const gear = GEAR_CHOICES.find((g) => g.grant === c.gear)?.label ?? 'None';
  return `${c.join ? JOIN_LABEL : "Doesn't join the network"}. Gear access: ${gear}.`;
}
