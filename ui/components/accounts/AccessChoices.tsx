'use client';

// The access choices GIVE ACCESS and the drawer share (ui.md §2.2, D14): apps
// and devices, and the Rasputin role, each its own grant. Since the
// 2026-11-30 amendments no choice signs in with two steps; a privileged
// choice for a person whose setup is pending says when the role starts.

import { useId } from 'react';
import { DIM, FG } from '../kit';
import { MONO } from '../ui-theme';
import type { PersonRow } from '../../lib/accounts';
import { isPrivileged, startsAfterSetup } from './state';

export const APPS_CHOICES: Array<{ value: string; label: string; note: string }> = [
  { value: '', label: 'None', note: 'No apps or devices.' },
  { value: 'user', label: 'User', note: 'Signs in to apps and adds their own devices to your private network.' },
  { value: 'admin', label: 'Administrator', note: 'Also an administrator inside apps.' },
];

export const ROLE_CHOICES: Array<{ value: string; label: string; note: string }> = [
  { value: '', label: 'None', note: 'No access to Rasputin itself' },
  { value: 'viewer', label: 'Viewer', note: 'Sees the cluster, changes nothing' },
  {
    value: 'operator',
    label: 'Operator',
    note: 'Deploys and updates catalog apps, sets their secrets and runs system updates; sees the rest.',
  },
  { value: 'admin', label: 'Admin', note: 'Changes anything, including accounts.' },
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

// A choice the viewer holds but can't change, shown as text: a disabled
// radio paints its checked state too faintly to read as set (#1020).
function HeldChoice({ legend, choice }: { legend: string; choice: { label: string; note: string } }) {
  const id = useId();
  return (
    <div role="group" aria-labelledby={id} style={{ margin: '0 0 12px' }}>
      <p id={id} style={rowLabel}>
        {legend}
      </p>
      <div style={{ display: 'flex', gap: 8, alignItems: 'baseline', marginBottom: 4, color: FG, fontSize: 11, fontFamily: MONO }}>
        <span style={{ minWidth: 110 }}>{choice.label}</span>
        <span style={noteStyle}>{choice.note}</span>
      </div>
      <p style={{ ...noteStyle, margin: 0 }}>You can&apos;t change your own role.</p>
    </div>
  );
}

export function AccessChoices({
  person,
  apps,
  role,
  onApps,
  onRole,
  roleLocked = false,
}: {
  person: PersonRow;
  apps: string;
  role: string;
  onApps: (v: string) => void;
  onRole: (v: string) => void;
  /** Your own role: shown as text, not a control (the api refuses it too). */
  roleLocked?: boolean;
}) {
  // A designation exists only while the person's setup is pending, so it is
  // the fact that says a privileged role would wait for that setup.
  const setupPending = person.designated !== null;
  return (
    <>
      <Radios name={`apps-${person.id}`} legend="APPS & DEVICES" choices={APPS_CHOICES} value={apps} onChange={onApps} />
      {roleLocked ? (
        // The held value is the api's fact (person.role), not the drawer's state.
        <HeldChoice
          legend="RASPUTIN ROLE"
          choice={ROLE_CHOICES.find((c) => c.value === person.role) ?? { label: person.role, note: '' }}
        />
      ) : (
        <Radios name={`role-${person.id}`} legend="RASPUTIN ROLE" choices={ROLE_CHOICES} value={role} onChange={onRole} />
      )}
      {setupPending && isPrivileged(role, apps) && <p style={{ ...noteStyle, margin: '0 0 12px' }}>{startsAfterSetup(person)}</p>}
    </>
  );
}
