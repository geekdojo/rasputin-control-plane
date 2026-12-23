'use client';

// The RADIUS tab's DEVICES (geekdojo/geekdojo-brain#1047, radius.md §9): the
// registered network devices, each with its name, address, uses, "secret
// SET", a MOVED note while it may still point at an old address, EDIT and
// REMOVE; and ADD A DEVICE. A shared secret is write-only: the field is
// masked, GENERATE fills it with 16 letters and digits and copies them
// without ever showing them as text, and the field is emptied once sent. The
// api checks the secret, never the browser. EDIT sends no secret unless one
// is typed, and sends the device's profile and Disconnect port back as they
// were. The console adds UDP devices only; RadSec stays in the api.

import { useMemo, useState } from 'react';
import { Btn, DIM, FG, Hint, Input, tdStyle } from '../kit';
import { MONO } from '../ui-theme';
import { addDevice, editDevice, generateSharedSecret, type DeviceBody, type RadiusDevice, type RandomBytes } from '../../lib/radius';
import { go as goTo } from '../profile/PreUpdateSignIn';
import { rowLabel } from './AccessChoices';
import { ChangeOutcome } from './ChangeOutcome';
import { RadiusJobOutcome, useRadiusJob } from './radiusState';
import { useAccountChange } from './useAccountChange';

export const MOVED_NOTE = "MOVED: this device may still point at the control plane's old address.";

export interface RadiusDevicesDeps {
  rand?: RandomBytes;
  /** Copies a generated secret; the default is the clipboard. */
  copy: (value: string) => Promise<void>;
  addDevice: (body: DeviceBody) => ReturnType<typeof addDevice>;
  editDevice: (id: string, body: DeviceBody) => ReturnType<typeof editDevice>;
}

export const DEFAULT_DEVICES_DEPS: RadiusDevicesDeps = {
  copy: async (value) => {
    await navigator.clipboard?.writeText(value);
  },
  addDevice,
  editDevice,
};

function usesWords(u: RadiusDevice['uses']): string {
  return [u.gear && 'Gear sign-in', u.access && 'Wi-Fi and port access'].filter(Boolean).join(', ') || '-';
}

const noFollow = () => {};

/** The add and edit form: name, address, uses and a masked shared secret. */
function DeviceForm({ device, deps, onDone }: { device: RadiusDevice | null; deps: RadiusDevicesDeps; onDone: () => void }) {
  const [name, setName] = useState(device?.name ?? '');
  const [address, setAddress] = useState(device?.address ?? '');
  const [gear, setGear] = useState(device?.uses.gear ?? true);
  const [access, setAccess] = useState(device?.uses.access ?? false);
  const [secret, setSecret] = useState('');
  const change = useAccountChange(useMemo(() => ({ follow: noFollow, go: goTo }), []));
  const generate = () => {
    const s = generateSharedSecret(deps.rand);
    setSecret(s);
    void deps.copy(s).catch(() => {
      // A clipboard that refuses leaves the value in the field to paste by hand.
    });
  };
  const submit = () => {
    const typed = secret;
    setSecret('');
    const body: DeviceBody = { name: name.trim(), address: address.trim(), uses: { gear, access }, transport: 'udp' };
    if (typed) body.secret = typed;
    void change.run(() => {
      if (!device) return deps.addDevice(body);
      return deps.editDevice(device.id, {
        ...body,
        transport: device.transport === 'radsec' ? 'radsec' : 'udp',
        profile: device.profile,
        disconnectPort: device.disconnectPort,
      });
    });
  };
  return (
    <div data-device-form style={{ margin: '12px 0', fontFamily: MONO }}>
      <p style={rowLabel}>{device ? `EDIT ${device.name}` : 'ADD A DEVICE'}</p>
      <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', marginBottom: 8 }}>
        <Input aria-label="Device name" placeholder="Name" value={name} onChange={(e) => setName(e.target.value)} />
        <Input aria-label="Device address" placeholder="192.168.1.20" value={address} onChange={(e) => setAddress(e.target.value)} />
      </div>
      <div style={{ display: 'flex', gap: 14, marginBottom: 8, color: FG, fontSize: 11 }}>
        <label style={{ display: 'inline-flex', gap: 6 }}>
          <input type="checkbox" aria-label="Gear sign-in" checked={gear} onChange={(e) => setGear(e.target.checked)} />
          Gear sign-in
        </label>
        <label style={{ display: 'inline-flex', gap: 6 }}>
          <input type="checkbox" aria-label="Wi-Fi and port access" checked={access} onChange={(e) => setAccess(e.target.checked)} />
          Wi-Fi and port access
        </label>
      </div>
      <div style={{ display: 'flex', gap: 8, alignItems: 'center', marginBottom: 8 }}>
        <Input
          aria-label="Shared secret"
          type="password"
          autoComplete="off"
          placeholder={device ? 'Leave empty to keep the saved secret' : 'Shared secret'}
          value={secret}
          onChange={(e) => setSecret(e.target.value)}
        />
        <Btn small onClick={generate}>
          GENERATE
        </Btn>
      </div>
      <Hint style={{ marginBottom: 8 }}>GENERATE copies the new secret, so you can paste it into the device.</Hint>
      <ChangeOutcome change={change} />
      <div style={{ display: 'flex', gap: 8 }}>
        <Btn small onClick={onDone}>
          CANCEL
        </Btn>
        <Btn small variant="primary" disabled={change.busy || !name.trim() || !address.trim()} onClick={submit}>
          {device ? 'SAVE' : 'ADD'}
        </Btn>
      </div>
    </div>
  );
}

export function RadiusDevices({ devices, deps = DEFAULT_DEVICES_DEPS }: { devices: RadiusDevice[]; deps?: RadiusDevicesDeps }) {
  const remove = useRadiusJob();
  const [form, setForm] = useState<{ device: RadiusDevice | null } | null>(null);
  return (
    <section data-radius-devices style={{ margin: '16px 0' }}>
      <p style={rowLabel}>DEVICES</p>
      {devices.length === 0 ? (
        <Hint>No devices yet.</Hint>
      ) : (
        <table style={{ borderCollapse: 'collapse', width: '100%' }}>
          <tbody>
            {devices.map((d) => (
              <tr key={d.id} data-radius-device={d.id}>
                <td style={tdStyle}>{d.name}</td>
                <td style={tdStyle}>{d.address}</td>
                <td style={tdStyle}>{usesWords(d.uses)}</td>
                <td style={{ ...tdStyle, color: DIM }}>{d.transport === 'udp' ? 'secret SET' : 'RadSec'}</td>
                <td style={tdStyle}>
                  {d.moved && (
                    <span data-moved style={{ color: '#facc15' }}>
                      {MOVED_NOTE}
                    </span>
                  )}
                </td>
                <td style={tdStyle}>
                  <div style={{ display: 'flex', gap: 6 }}>
                    <Btn small aria-label={`EDIT ${d.name}`} onClick={() => setForm({ device: d })}>
                      EDIT
                    </Btn>
                    <Btn
                      small
                      variant="danger"
                      aria-label={`REMOVE ${d.name}`}
                      disabled={remove.busy}
                      onClick={() => void remove.run('radius.device_remove', { deviceId: d.id })}
                    >
                      REMOVE
                    </Btn>
                  </div>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      <RadiusJobOutcome job={remove} />
      {form ? (
        <DeviceForm key={form.device?.id ?? 'new'} device={form.device} deps={deps} onDone={() => setForm(null)} />
      ) : (
        <div style={{ marginTop: 8 }}>
          <Btn small onClick={() => setForm({ device: null })}>
            ADD A DEVICE
          </Btn>
        </div>
      )}
    </section>
  );
}
