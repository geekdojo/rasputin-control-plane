'use client';

// ADD CLAIM and a claim's EDIT (geekdojo/geekdojo-brain#1021, ui.md §2.3):
// a name (2 to 40 lowercase letters, digits or _), a kind (text, list, yes/no
// or number), optional allowed values, and the apps that receive it, each
// ticked, or ALL APPS, which ticks every listed one. One Job,
// accounts.define_claim; the api refuses a name or app that would carry
// access when the request arrives, and its sentence shows here.

import { useState } from 'react';
import { Btn, DIM, Drawer, FG, Hint, Input, Select } from '../kit';
import { MONO } from '../ui-theme';
import { requestChange } from '../../lib/accounts';
import type { ClaimApp, ClaimRow } from '../../lib/accounts-defs';
import { rowLabel } from './AccessChoices';
import { ChangeOutcome } from './ChangeOutcome';
import { useAccountChange, type ChangeDeps } from './useAccountChange';

/** The kinds a person chooses, and the kind each sends. */
export const CLAIM_KINDS: Array<{ value: string; label: string }> = [
  { value: 'text', label: 'Text' },
  { value: 'list', label: 'List' },
  { value: 'boolean', label: 'Yes/no' },
  { value: 'number', label: 'Number' },
];

/** The allowed values as typed: comma-separated, trimmed, none empty. */
export function splitValues(s: string): string[] {
  return s
    .split(',')
    .map((v) => v.trim())
    .filter(Boolean);
}

/** define_claim's spec: values and clients only when there are any. */
export function claimSpec(name: string, kind: string, values: string[], clients: string[]): Record<string, unknown> {
  return {
    name,
    kind,
    ...(values.length && kind !== 'boolean' ? { values } : {}),
    ...(clients.length ? { clients } : {}),
  };
}

const field = { marginTop: 12 } as const;

export function ClaimDialog({
  claim,
  apps,
  deps,
  onClose,
}: {
  /** The claim to edit, or undefined for ADD CLAIM. */
  claim?: ClaimRow;
  apps: ClaimApp[];
  deps: ChangeDeps;
  onClose: () => void;
}) {
  const change = useAccountChange(deps);
  const [name, setName] = useState(claim?.name ?? '');
  const [kind, setKind] = useState(claim?.kind ?? 'text');
  const [values, setValues] = useState((claim?.values ?? []).join(', '));
  const [clients, setClients] = useState<string[]>(claim?.clients ?? []);
  const all = apps.length > 0 && apps.every((a) => clients.includes(a.clientId));
  const tick = (id: string, on: boolean) => setClients((cs) => (on ? [...cs.filter((c) => c !== id), id] : cs.filter((c) => c !== id)));

  return (
    <Drawer title={claim ? `EDIT ${claim.name}` : 'ADD CLAIM'} onClose={onClose}>
      <div style={{ flex: 1, overflowY: 'auto', padding: '16px 20px', fontFamily: MONO, color: FG }}>
        <ChangeOutcome change={change} />
        <div style={field}>
          <p style={rowLabel}>NAME</p>
          <Input aria-label="Claim name" value={name} disabled={!!claim} onChange={(e) => setName(e.target.value)} style={{ display: 'block' }} />
        </div>
        <div style={field}>
          <p style={rowLabel}>KIND</p>
          <Select aria-label="Claim kind" value={kind} onChange={(e) => setKind(e.target.value)}>
            {CLAIM_KINDS.map((k) => (
              <option key={k.value} value={k.value}>
                {k.label}
              </option>
            ))}
          </Select>
        </div>
        {kind !== 'boolean' && (
          <div style={field}>
            <p style={rowLabel}>ALLOWED VALUES</p>
            <Input
              aria-label="Allowed values"
              placeholder="any value"
              value={values}
              onChange={(e) => setValues(e.target.value)}
              style={{ display: 'block', width: '100%' }}
            />
            <span style={{ color: DIM, fontSize: 9 }}>Separate values with commas. Leave it empty to allow any value.</span>
          </div>
        )}
        <fieldset style={{ border: 'none', padding: 0, margin: '12px 0' }}>
          <legend style={rowLabel}>APPS THAT RECEIVE IT</legend>
          {apps.length === 0 && <Hint>No app can receive claims yet.</Hint>}
          {apps.length > 0 && (
            <label style={{ display: 'block', fontSize: 11 }}>
              <input type="checkbox" aria-label="All apps" checked={all} onChange={(e) => setClients(e.target.checked ? apps.map((a) => a.clientId) : [])} /> All apps
            </label>
          )}
          {apps.map((a) => (
            <label key={a.clientId} style={{ display: 'block', fontSize: 11 }}>
              <input type="checkbox" aria-label={a.name} checked={clients.includes(a.clientId)} onChange={(e) => tick(a.clientId, e.target.checked)} /> {a.name}
            </label>
          ))}
        </fieldset>
        <Btn
          variant="primary"
          small
          disabled={change.busy || !name.trim()}
          onClick={() =>
            change.run((token) =>
              requestChange({ kind: 'accounts.define_claim', spec: claimSpec(name.trim(), kind, splitValues(values), clients) }, token),
            )
          }
        >
          SAVE
        </Btn>
      </div>
    </Drawer>
  );
}
