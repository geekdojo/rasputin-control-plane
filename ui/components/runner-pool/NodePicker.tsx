'use client';

import { boardRow, nodeOffline, pickAll, runningText } from '../../lib/runner-pool';
import type { Node, RunnerPoolCandidate } from '../../lib/types';
import { ACCENT } from '../ui-theme';
import { Badge, DIM, FG, HAIR_SOFT } from '../kit';

// The node list the deploy drawer and the pool's page share
// (geekdojo/geekdojo-brain#1233). A row is a checkbox, the hostname and what
// else runs there, and nothing more (Bryce, 2027-01-01: "the only question
// is, what else is running on this node?"). A node the api refuses shows
// the api's sentence in place of what runs there, and its checkbox is
// disabled; a member that became refused can be cleared, never re-ticked.
// A node that cannot take a job now (a hold, another pool, offline) keeps
// its row and shows the api's notEligibleNow sentence in one more line.

const rowStyle = {
  display: 'grid',
  gridTemplateColumns: '16px 110px 1fr auto',
  gap: 8,
  alignItems: 'center',
  padding: '4px 0',
  borderBottom: `1px solid ${HAIR_SOFT}`,
  fontSize: 10,
} as const;

export function NodePicker({
  rows,
  nodes,
  ticked,
  onChange,
  coordinator,
  allLabel,
  disabled = false,
}: {
  rows: readonly RunnerPoolCandidate[];
  /** GET /api/nodes, null when it failed: what runs where, and which is offline. */
  nodes: readonly Node[] | null;
  ticked: ReadonlySet<string>;
  onChange: (next: Set<string>) => void;
  /** The chosen coordinator's node, badged; it stays pickable. */
  coordinator?: string;
  /** The ALL row's label; no ALL row without one. */
  allLabel?: string;
  disabled?: boolean;
}) {
  const all = pickAll(rows);
  const allTicked = all.length > 0 && all.every((id) => ticked.has(id));

  function toggle(id: string) {
    const next = new Set(ticked);
    if (next.has(id)) next.delete(id);
    else next.add(id);
    onChange(next);
  }

  function toggleAll() {
    const next = new Set(ticked);
    for (const id of all) {
      if (allTicked) next.delete(id);
      else next.add(id);
    }
    onChange(next);
  }

  return (
    <div data-panel="nodes" style={{ display: 'flex', flexDirection: 'column' }}>
      {allLabel && (
        <label style={rowStyle}>
          <input type="checkbox" checked={allTicked} disabled={disabled || all.length === 0} onChange={toggleAll} aria-label={allLabel} />
          <span style={{ color: FG, fontSize: 9, letterSpacing: '0.08em' }}>{allLabel}</span>
          <span />
          <span />
        </label>
      )}
      {rows.map((c) => {
        const row = boardRow(c, ticked.has(c.nodeId));
        const name = c.hostname || c.nodeId;
        const offline = nodeOffline(c.nodeId, nodes);
        return (
          <label key={c.nodeId} data-node={c.nodeId} style={{ ...rowStyle, opacity: row.disabled ? 0.55 : 1 }}>
            <input
              type="checkbox"
              checked={row.checked}
              disabled={disabled || row.disabled}
              onChange={() => toggle(c.nodeId)}
              aria-label={`Use ${name}`}
            />
            <span style={{ color: FG }}>{name}</span>
            <span style={{ display: 'flex', flexDirection: 'column', lineHeight: 1.5 }}>
              <span data-runs style={{ color: row.reason ? '#facc15' : DIM }}>
                {row.reason ?? runningText(c.nodeId, nodes)}
              </span>
              {!row.reason && c.notEligibleNow && (
                <span data-not-now style={{ color: '#facc15' }}>
                  {c.notEligibleNow}
                </span>
              )}
            </span>
            <span style={{ display: 'flex', gap: 4 }}>
              {c.nodeId === coordinator && <Badge color={ACCENT}>COORDINATOR</Badge>}
              {offline && <Badge>OFFLINE</Badge>}
            </span>
          </label>
        );
      })}
    </div>
  );
}
