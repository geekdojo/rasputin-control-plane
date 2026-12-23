'use client';

// The network choices (geekdojo/geekdojo-brain#1047): "Join the network"
// and gear access, None or Read-only, from networkGrants.ts. GIVE ACCESS and
// another person's drawer both show them, while RADIUS is enabled.

import { FG } from '../kit';
import { rowLabel } from './AccessChoices';
import { GEAR_CHOICES, JOIN_LABEL, type NetworkChoice } from './networkGrants';

export function NetworkChoices({
  choice,
  onChange,
  name,
}: {
  choice: NetworkChoice;
  onChange: (c: NetworkChoice) => void;
  /** The radio group's name, unique on the page. */
  name: string;
}) {
  return (
    <fieldset data-network-choices style={{ border: 'none', padding: 0, margin: '0 0 12px' }}>
      <legend style={rowLabel}>NETWORK</legend>
      <label style={{ display: 'flex', gap: 8, color: FG, fontSize: 11, marginBottom: 8 }}>
        <input
          type="checkbox"
          aria-label={JOIN_LABEL}
          checked={choice.join}
          onChange={(e) => onChange({ ...choice, join: e.target.checked })}
        />
        {JOIN_LABEL}
      </label>
      <p style={rowLabel}>GEAR ACCESS</p>
      {GEAR_CHOICES.map((g) => (
        <label key={g.label} style={{ display: 'inline-flex', gap: 6, marginRight: 14, color: FG, fontSize: 11 }}>
          <input
            type="radio"
            name={name}
            aria-label={`Gear access ${g.label}`}
            checked={choice.gear === g.grant}
            onChange={() => onChange({ ...choice, gear: g.grant })}
          />
          {g.label}
        </label>
      ))}
    </fieldset>
  );
}
