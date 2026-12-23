'use client';

// DEVICES in the person drawer (geekdojo/geekdojo-brain#1036, ui.md §2.2):
// the private-network devices the person joined by signing in, with REMOVE
// DEVICE, a Job that asks to confirm the api's sentence first. The list is
// read again when person is, which a followed Job's end causes.

import { useCallback } from 'react';
import { Btn, DIM, FG, Hint } from '../kit';
import { MONO } from '../ui-theme';
import type { PersonRow } from '../../lib/accounts';
import { useRead } from '../../lib/accounts-defs';
import { deviceState, DEVICES_UNREAD, listPersonDevices, removePersonDevice } from '../../lib/devices';
import { rowLabel } from './AccessChoices';
import { ChangeOutcome } from './ChangeOutcome';
import { useAccountChange, type ChangeDeps } from './useAccountChange';

export function PersonDevices({ person, deps }: { person: PersonRow; deps: ChangeDeps }) {
  const change = useAccountChange(deps);
  const id = person.id;
  const { data, error } = useRead(
    useCallback(() => listPersonDevices(id), [id]),
    person,
    DEVICES_UNREAD,
  );
  return (
    <section style={{ margin: '16px 0' }} data-person-devices>
      <p style={rowLabel}>DEVICES</p>
      <ChangeOutcome change={change} />
      {error && <Hint warn>{error}</Hint>}
      {data?.length === 0 && <Hint>No devices.</Hint>}
      {data?.map((d) => (
        <div
          key={d.id}
          data-device={d.id}
          style={{ display: 'flex', flexWrap: 'wrap', gap: 12, alignItems: 'center', marginBottom: 8, fontSize: 11, fontFamily: MONO }}
        >
          <span style={{ color: FG }}>{d.name || '-'}</span>
          <span style={{ color: DIM }}>{deviceState(d)}</span>
          <Btn
            small
            variant="danger"
            aria-label={`REMOVE DEVICE ${d.name}`}
            disabled={change.busy}
            onClick={() => change.run((token) => removePersonDevice(id, d.id, token))}
          >
            REMOVE DEVICE
          </Btn>
        </div>
      ))}
    </section>
  );
}
