'use client';

// The role drawer (geekdojo/geekdojo-brain#1290, capabilities.md §4.1-4.4):
// ADD ROLE, a custom role to edit, or a built-in role to read. A role is its
// name, description and operations, ticked by task (TaskChecklist) and saved
// as operation numbers: accounts.define_role for a new role,
// accounts.edit_role with the whole set for one that exists. A save that
// changes what a holder can do first shows who gains and loses what, and
// waits for CONFIRM; one that would give the signed-in person an operation
// they lack is refused up front. A built-in role is read-only and offers
// DUPLICATE, which sends define_role with the role as its source. DELETE
// shows only while nobody holds the role or waits to be given it. The api's
// guard stays the control.

import { useState } from 'react';
import { ConfirmModal } from '../ConfirmModal';
import { Btn, Drawer, Hint, Input } from '../kit';
import { MONO } from '../ui-theme';
import { requestChange, type Group, type PersonRow } from '../../lib/accounts';
import type { OperationsRead, RoleView } from '../../lib/roles';
import { rowLabel } from './AccessChoices';
import { ChangeOutcome } from './ChangeOutcome';
import {
  assignableOpsOf,
  byTask,
  heldByNobody,
  heldSentence,
  holderMoves,
  holdersOf,
  needsSignIn,
  ownGain,
  previewLines,
  SIGN_IN_AGAIN,
} from './roleModel';
import { OWN_GAIN } from './roleSets';
import { TaskChecklist } from './TaskChecklist';
import { useAccountChange, type ChangeDeps, type Send } from './useAccountChange';

export const BUILT_IN_NOTE = 'Built-in roles keep the operations Rasputin gives them. Duplicate this role to change them.';

/** The define_role spec DUPLICATE sends: the new name and description, and the role it copies. */
export function duplicateSpec(source: string, name: string, description: string) {
  return { name: name.trim(), description: description.trim(), source };
}

/** The spec SAVE ROLE sends: operation numbers, sorted, never a task. */
export function saveSpec(role: RoleView | null, name: string, description: string, ticked: ReadonlySet<number>) {
  const operations = [...ticked].sort((a, b) => a - b);
  const base = { name: name.trim(), description: description.trim(), operations };
  return role ? { kind: 'accounts.edit_role', spec: { roleId: role.id, ...base } } : { kind: 'accounts.define_role', spec: base };
}

function DuplicateDrawer({ role, deps, onClose }: { role: RoleView; deps: ChangeDeps; onClose: () => void }) {
  const change = useAccountChange(deps);
  const [name, setName] = useState('');
  const [description, setDescription] = useState(role.description);
  return (
    <Drawer title={`DUPLICATE ${role.name}`} onClose={onClose}>
      <div style={{ flex: 1, overflowY: 'auto', padding: '16px 20px', fontFamily: MONO }}>
        <ChangeOutcome change={change} />
        <p style={rowLabel}>NAME</p>
        <Input aria-label="Role name" value={name} onChange={(e) => setName(e.target.value)} />
        <p style={rowLabel}>DESCRIPTION</p>
        <Input aria-label="Role description" value={description} onChange={(e) => setDescription(e.target.value)} />
        <div style={{ marginTop: 16 }}>
          <Btn
            variant="primary"
            small
            disabled={change.busy || !name.trim()}
            onClick={() => change.run((token) => requestChange({ kind: 'accounts.define_role', spec: duplicateSpec(role.id, name, description) }, token))}
          >
            DUPLICATE
          </Btn>
        </div>
      </div>
    </Drawer>
  );
}

export function RoleDrawer({
  role,
  table,
  ops,
  people,
  groups,
  me,
  deps,
  onClose,
}: {
  /** The role to edit or read; null for ADD ROLE. */
  role: RoleView | null;
  table: readonly RoleView[];
  ops: OperationsRead;
  people: readonly PersonRow[];
  groups: readonly Group[];
  /** The signed-in person's account id. */
  me: string | null;
  deps: ChangeDeps;
  onClose: () => void;
}) {
  const change = useAccountChange(deps);
  const builtIn = role?.builtIn ?? false;
  const [name, setName] = useState(role?.name ?? '');
  const [description, setDescription] = useState(role?.description ?? '');
  const [ticked, setTicked] = useState<Set<number>>(new Set((role?.operations ?? []).map((o) => o.no)));
  const [refused, setRefused] = useState<string | null>(null);
  const [pending, setPending] = useState<{ lines: string[]; signIn: boolean; send: Send } | null>(null);
  const [duplicating, setDuplicating] = useState(false);

  if (duplicating && role) return <DuplicateDrawer role={role} deps={deps} onClose={onClose} />;

  const holders = role ? holdersOf(role.id, people, groups) : null;
  const save = () => {
    setRefused(null);
    const { kind, spec } = saveSpec(role, name, description, ticked);
    const send: Send = (token) => requestChange({ kind, spec }, token);
    if (!role) {
      void change.run(send);
      return;
    }
    const after = spec.operations;
    const actor = me ? people.find((p) => p.id === me) : undefined;
    const held = actor?.effectiveRoles ?? [];
    if (actor && held.includes(role.id) && ownGain(assignableOpsOf(held, table), assignableOpsOf(held, table, { id: role.id, ops: after }))) {
      setRefused(OWN_GAIN);
      return;
    }
    const moves = holderMoves(role.id, after, table, people);
    if (moves.length === 0) void change.run(send);
    else setPending({ lines: previewLines(moves, ops.operations), signIn: needsSignIn(moves, ops.operations), send });
  };

  return (
    <Drawer title={role ? role.name : 'ADD ROLE'} onClose={onClose}>
      <div style={{ flex: 1, overflowY: 'auto', padding: '16px 20px', fontFamily: MONO }}>
        <ChangeOutcome change={change} />
        {refused && (
          <Hint warn style={{ margin: '8px 0' }}>
            {refused}
          </Hint>
        )}
        {builtIn && <Hint style={{ margin: '8px 0' }}>{BUILT_IN_NOTE}</Hint>}
        <p style={rowLabel}>NAME</p>
        <Input aria-label="Role name" value={name} disabled={builtIn} onChange={(e) => setName(e.target.value)} />
        <p style={rowLabel}>DESCRIPTION</p>
        <Input aria-label="Role description" value={description} disabled={builtIn} onChange={(e) => setDescription(e.target.value)} />
        <p style={{ ...rowLabel, marginTop: 16 }}>OPERATIONS</p>
        <TaskChecklist groups={byTask(ops)} ticked={ticked} onChange={setTicked} readOnly={builtIn} />
        <div style={{ display: 'flex', gap: 8, marginTop: 16, flexWrap: 'wrap' }}>
          {!builtIn && (
            <Btn variant="primary" small disabled={change.busy || !name.trim()} onClick={save}>
              SAVE ROLE
            </Btn>
          )}
          {role && (
            <Btn small disabled={change.busy} onClick={() => setDuplicating(true)}>
              DUPLICATE
            </Btn>
          )}
          {role && !builtIn && holders && heldByNobody(holders) && (
            <Btn
              small
              variant="danger"
              disabled={change.busy}
              onClick={() => change.run((token) => requestChange({ kind: 'accounts.delete_role', spec: { roleId: role.id } }, token))}
            >
              DELETE
            </Btn>
          )}
        </div>
        {role && !builtIn && holders && !heldByNobody(holders) && (
          <Hint style={{ margin: '8px 0' }}>{heldSentence(holders)}</Hint>
        )}
      </div>
      {pending && (
        <ConfirmModal
          title="CONFIRM"
          message={[...pending.lines, ...(pending.signIn ? [SIGN_IN_AGAIN] : [])].join(' ')}
          confirmLabel="CONFIRM"
          onConfirm={() => {
            const send = pending.send;
            setPending(null);
            void change.run(send);
          }}
          onCancel={() => setPending(null)}
        />
      )}
    </Drawer>
  );
}
