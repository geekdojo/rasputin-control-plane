'use client';

// A role's operations as a checklist (geekdojo/geekdojo-brain#1290,
// capabilities.md §4.4): one group per task, whose checkbox ticks or clears
// every operation in it and shows mixed while only some are ticked, and one
// checkbox per assignable operation with its sentence and its marks. The
// role is saved as operation numbers, never as tasks.

import { useEffect, useRef } from 'react';
import { DIM, FG } from '../kit';
import { MONO } from '../ui-theme';
import type { OperationView } from '../../lib/roles';
import { ANY_ACCESS, taskState, toggleTask, type TaskGroup } from './roleModel';

export const MARK_PRIVILEGED = 'Gives administrator-level power';
export const MARK_ANY_ACCESS = 'Can give its holder any access';

const markStyle = { color: DIM, fontSize: 9, letterSpacing: '0.05em', marginLeft: 8 } as const;
const rowStyle = { display: 'flex', gap: 8, alignItems: 'baseline', marginBottom: 4, color: FG, fontSize: 11, fontFamily: MONO } as const;

function TaskBox({ group, ticked, readOnly, onChange }: { group: TaskGroup; ticked: ReadonlySet<number>; readOnly: boolean; onChange: (next: Set<number>) => void }) {
  const ref = useRef<HTMLInputElement>(null);
  const state = taskState(group.ops, ticked);
  useEffect(() => {
    if (ref.current) ref.current.indeterminate = state === 'some';
  }, [state]);
  return (
    <label style={{ ...rowStyle, fontWeight: 600 }}>
      <input
        ref={ref}
        type="checkbox"
        aria-label={`Task ${group.task.title}`}
        data-state={state === 'some' ? 'mixed' : state === 'all' ? 'checked' : 'unchecked'}
        checked={state === 'all'}
        disabled={readOnly}
        onChange={() => onChange(toggleTask(group.ops, ticked))}
      />
      <span>{group.task.title}</span>
    </label>
  );
}

function OperationBox({ op, ticked, readOnly, onChange }: { op: OperationView; ticked: ReadonlySet<number>; readOnly: boolean; onChange: (next: Set<number>) => void }) {
  const on = ticked.has(op.no);
  return (
    <label style={{ ...rowStyle, marginLeft: 20 }} data-operation={op.name}>
      <input
        type="checkbox"
        aria-label={`Operation ${op.name}`}
        checked={on}
        disabled={readOnly}
        onChange={() => {
          const next = new Set(ticked);
          if (on) next.delete(op.no);
          else next.add(op.no);
          onChange(next);
        }}
      />
      <span>{op.sentence}</span>
      {op.privileged && (
        <span style={markStyle} data-mark="privileged">
          {MARK_PRIVILEGED}
        </span>
      )}
      {(ANY_ACCESS as readonly string[]).includes(op.name) && (
        <span style={markStyle} data-mark="any-access">
          {MARK_ANY_ACCESS}
        </span>
      )}
    </label>
  );
}

export function TaskChecklist({
  groups,
  ticked,
  onChange,
  readOnly = false,
}: {
  groups: readonly TaskGroup[];
  ticked: ReadonlySet<number>;
  onChange: (next: Set<number>) => void;
  readOnly?: boolean;
}) {
  return (
    <div data-checklist>
      {groups.map((g) => (
        <fieldset key={g.task.id} style={{ border: 'none', padding: 0, margin: '0 0 10px' }} data-task={g.task.id}>
          <TaskBox group={g} ticked={ticked} readOnly={readOnly} onChange={onChange} />
          {g.ops.map((op) => (
            <OperationBox key={op.no} op={op} ticked={ticked} readOnly={readOnly} onChange={onChange} />
          ))}
        </fieldset>
      ))}
    </div>
  );
}
