'use client';

// RASPUTIN ROLES (geekdojo/geekdojo-brain#1290, capabilities.md §4.4): a
// person's own roles as a set, one checkbox per role in the table with its
// description. In one's own drawer a role can be cleared, not ticked: a box
// for a role not held when the drawer opened is disabled, and the guard's
// own_gain sentence says why.
// Without a readable table it shows the read's sentence and no checkbox.

import { DIM, FG, Hint } from '../kit';
import { MONO } from '../ui-theme';
import type { RoleView } from '../../lib/roles';
import { OWN_GAIN } from './roleSets';

const noteStyle = { color: DIM, fontSize: 10, fontFamily: MONO, lineHeight: 1.5 } as const;
const legendStyle = { color: DIM, fontSize: 9, letterSpacing: '0.1em', fontFamily: MONO, margin: '0 0 6px' } as const;

export function RoleChecks({
  table,
  error,
  roles,
  onRoles,
  own = false,
  held = [],
}: {
  table: readonly RoleView[] | null;
  /** The roles read's sentence, shown in place of the checkboxes. */
  error: string | null;
  roles: readonly string[];
  onRoles: (roles: string[]) => void;
  /** The signed-in person's own drawer. */
  own?: boolean;
  /** The own roles held when the drawer opened: in one's own drawer, the only ones that can be ticked. */
  held?: readonly string[];
}) {
  return (
    <fieldset style={{ border: 'none', padding: 0, margin: '0 0 12px' }} data-role-checks>
      <legend style={legendStyle}>RASPUTIN ROLES</legend>
      {!table ? (
        error && <Hint warn>{error}</Hint>
      ) : (
        <>
          {table.map((r) => {
            const on = roles.includes(r.id);
            return (
              <label key={r.id} style={{ display: 'flex', gap: 8, alignItems: 'baseline', marginBottom: 4, color: FG, fontSize: 11, fontFamily: MONO }}>
                <input
                  type="checkbox"
                  aria-label={`Role ${r.name}`}
                  checked={on}
                  disabled={own && !held.includes(r.id)}
                  onChange={(e) => onRoles(e.target.checked ? [...new Set([...roles, r.id])].sort() : roles.filter((x) => x !== r.id))}
                />
                <span style={{ minWidth: 110 }}>{r.name}</span>
                <span style={noteStyle}>{r.description}</span>
              </label>
            );
          })}
          {own && <p style={{ ...noteStyle, margin: '0 0 8px' }}>{OWN_GAIN}</p>}
        </>
      )}
    </fieldset>
  );
}
