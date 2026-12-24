'use client';

// The access choices GIVE ACCESS and the drawer share (ui.md §2.2, D14): apps
// and devices, and the person's own Rasputin roles, each its own grant.
// Since the 2026-11-30 amendments no choice signs in with two steps; a
// privileged choice for a person whose setup is pending says when the role
// starts. The roles are a set of checkboxes over the role table
// (RoleChecks, geekdojo/geekdojo-brain#1290); roleNote is what the drawer
// says under them (the roles their groups give, a refusal).

import type { ReactNode } from 'react';
import { DIM, FG } from '../kit';
import { MONO } from '../ui-theme';
import type { PersonRow } from '../../lib/accounts';
import { anyPrivileged } from './roleModel';
import { RoleChecks } from './RoleChecks';
import { startsAfterSetup } from './state';
import type { Roles } from './useRoles';

export const APPS_CHOICES: Array<{ value: string; label: string; note: string }> = [
  { value: '', label: 'None', note: 'No apps or devices.' },
  { value: 'user', label: 'User', note: 'Signs in to apps and adds their own devices to your private network.' },
  { value: 'admin', label: 'Administrator', note: 'Also an administrator inside apps.' },
];

export const rowLabel = { color: DIM, fontSize: 9, letterSpacing: '0.1em', fontFamily: MONO, margin: '0 0 6px' } as const;
const noteStyle = { color: DIM, fontSize: 10, fontFamily: MONO, lineHeight: 1.5 } as const;

function Radios({
  name,
  legend,
  choices,
  value,
  onChange,
}: {
  name: string;
  legend: string;
  choices: typeof APPS_CHOICES;
  value: string;
  onChange: (v: string) => void;
}) {
  return (
    <fieldset style={{ border: 'none', padding: 0, margin: '0 0 12px' }}>
      <legend style={rowLabel}>{legend}</legend>
      {choices.map((c) => (
        <label key={c.value} style={{ display: 'flex', gap: 8, alignItems: 'baseline', marginBottom: 4, color: FG, fontSize: 11, fontFamily: MONO }}>
          <input type="radio" aria-label={`${legend}: ${c.label}`} name={name} value={c.value} checked={value === c.value} onChange={() => onChange(c.value)} />
          <span style={{ minWidth: 110 }}>{c.label}</span>
          <span style={noteStyle}>{c.note}</span>
        </label>
      ))}
    </fieldset>
  );
}

export function AccessChoices({
  person,
  apps,
  onApps,
  roles,
  onRoles,
  read,
  own = false,
  held,
  roleNote,
}: {
  person: PersonRow;
  apps: string;
  onApps: (v: string) => void;
  /** The chosen own roles, a set. */
  roles: readonly string[];
  onRoles: (v: string[]) => void;
  /** The role table and operations (useRoles). */
  read: Pick<Roles, 'table' | 'ops' | 'tableError'>;
  /** The signed-in person's own drawer: roles can be cleared, not ticked. */
  own?: boolean;
  /** The own roles held when the drawer opened. */
  held?: readonly string[];
  /** Shown under the role row. */
  roleNote?: ReactNode;
}) {
  // A designation exists only while the person's setup is pending, so it is
  // the fact that says a privileged role would wait for that setup.
  const setupPending = person.designated !== null;
  const privileged = apps === 'admin' || (read.table !== null && anyPrivileged(roles, read.table, read.ops?.operations ?? null));
  return (
    <>
      <Radios name={`apps-${person.id}`} legend="APPS & DEVICES" choices={APPS_CHOICES} value={apps} onChange={onApps} />
      <RoleChecks table={read.table} error={read.tableError} roles={roles} onRoles={onRoles} own={own} held={held} />
      {roleNote}
      {setupPending && privileged && <p style={{ ...noteStyle, margin: '0 0 12px' }}>{startsAfterSetup(person)}</p>}
    </>
  );
}
