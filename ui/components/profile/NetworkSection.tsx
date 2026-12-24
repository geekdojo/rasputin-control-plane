'use client';

// NETWORK on Profile and "Your account" (geekdojo/geekdojo-brain#1047,
// ui.md §3): a person's own network password and Wi-Fi certificates. It
// reads GET /api/me/network and shows only what the api offers; a failed read
// shows nothing, so no network write can be made. It reads again on each of
// the page's profile reads (tick), so one /ws/me socket feeds the page.
//
// Both secrets are write-only: each field is emptied before its request is
// sent, and the api checks them, never the browser. Each write runs at a
// fresh sign-in, whose {next} goes to go. A certificate that is ready is
// downloaded once with DOWNLOAD, then read again, so its button goes.

import { useCallback, useEffect, useRef, useState } from 'react';
import { Btn, FG, Hint, Input, SectionLabel, Select, tdStyle } from '../kit';
import { ChangeOutcome } from '../accounts/ChangeOutcome';
import { useAccountChange } from '../accounts/useAccountChange';
import { errorSentence } from '../../lib/api';
import {
  deviceWords,
  PLATFORM_LABELS,
  saveFile as defaultSaveFile,
  type CertificatePlatform,
  type NetworkClient,
  type SaveFile,
  type SelfNetworkView,
} from '../../lib/radius';
import { CHANGE_SENT } from './copy';
import { noFollow } from './parts';

export const NETWORK_ID = 'network';
export const PASSWORD_LOCKOUT = 'After 100 wrong tries in a row this password is turned off. Set a new one to turn it back on.';
// PASSWORD_NOT_ACCOUNT warns against reusing the account password, shown
// before the button (Bryce, 2026-12-24; geekdojo/geekdojo-brain#1054).
export const PASSWORD_NOT_ACCOUNT = "Network gear sees this password when you sign in to it, so don't use your Rasputin account password here.";
export const DOWNLOAD_FAILED = "Rasputin couldn't download the certificate. Try again.";

const label = { color: '#888', fontSize: 9, letterSpacing: '0.1em', margin: '12px 0 6px' } as const;

function PasswordPart({ set, client, go }: { set: boolean; client: NetworkClient; go: (next: string) => void }) {
  const field = useRef<HTMLInputElement>(null);
  const change = useAccountChange({ follow: noFollow, go });
  const submit = () => {
    const el = field.current;
    if (!el) return;
    const password = el.value;
    el.value = '';
    void change.run(() => client.setPassword(password));
  };
  return (
    <div data-network-password>
      <p style={label}>NETWORK PASSWORD</p>
      <p style={{ color: FG, fontSize: 11, margin: '0 0 6px' }}>{set ? 'SET' : 'NOT SET'}</p>
      <Hint style={{ marginBottom: 6 }}>{PASSWORD_NOT_ACCOUNT}</Hint>
      <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
        <Input ref={field} aria-label="Network password" type="password" autoComplete="new-password" defaultValue="" />
        <Btn small disabled={change.busy} onClick={submit}>
          {set ? 'CHANGE' : 'SET'}
        </Btn>
      </div>
      <Hint style={{ marginTop: 6 }}>{PASSWORD_LOCKOUT}</Hint>
      <ChangeOutcome change={change} sent={CHANGE_SENT} />
    </div>
  );
}

function CertificatesPart({
  view,
  client,
  go,
  saveFile,
  reread,
}: {
  view: SelfNetworkView;
  client: NetworkClient;
  go: (next: string) => void;
  saveFile: SaveFile;
  reread: () => void;
}) {
  const change = useAccountChange({ follow: noFollow, go });
  const [platform, setPlatform] = useState<CertificatePlatform>('apple');
  const [name, setName] = useState('');
  const importField = useRef<HTMLInputElement>(null);
  const [downloadError, setDownloadError] = useState<string | null>(null);
  const add = () => {
    const el = importField.current;
    if (!el) return;
    const importPassword = el.value;
    el.value = '';
    void change.run(() => client.addCertificate({ platform, name: name.trim(), importPassword }));
  };
  const download = (jobId: string) => async () => {
    setDownloadError(null);
    try {
      saveFile(await client.download(jobId));
    } catch (e) {
      setDownloadError(errorSentence(e, DOWNLOAD_FAILED));
    }
    reread();
  };
  return (
    <div data-network-certificates>
      <p style={label}>WI-FI CERTIFICATES</p>
      {view.files.map((jobId) => (
        <div key={jobId} style={{ marginBottom: 6 }}>
          <Btn small variant="primary" onClick={download(jobId)}>
            DOWNLOAD
          </Btn>{' '}
          <span style={{ color: FG, fontSize: 11 }}>Your new certificate is ready to download once.</span>
        </div>
      ))}
      {downloadError && <Hint warn>{downloadError}</Hint>}
      {view.devices.length === 0 ? (
        <Hint>No Wi-Fi certificates.</Hint>
      ) : (
        <table style={{ borderCollapse: 'collapse', width: '100%' }}>
          <tbody>
            {view.devices.map((d) => (
              <tr key={d.id} data-network-device={d.id}>
                <td style={tdStyle}>{deviceWords(d)}</td>
                <td style={tdStyle}>
                  <Btn small disabled={change.busy} aria-label={`REVOKE ${d.name}`} onClick={() => change.run(() => client.revokeCertificate(d.id))}>
                    REVOKE
                  </Btn>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      <p style={label}>ADD A DEVICE</p>
      <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', alignItems: 'center' }}>
        <Select aria-label="Platform" value={platform} onChange={(e) => setPlatform(e.target.value as CertificatePlatform)}>
          {PLATFORM_LABELS.map((p) => (
            <option key={p.platform} value={p.platform}>
              {p.label}
            </option>
          ))}
        </Select>
        <Input aria-label="Device name" placeholder="Name" value={name} onChange={(e) => setName(e.target.value)} />
        <Input ref={importField} aria-label="Import password" type="password" autoComplete="new-password" defaultValue="" />
        <Btn small disabled={change.busy || !name.trim()} onClick={add}>
          ADD
        </Btn>
      </div>
      <ChangeOutcome change={change} sent={CHANGE_SENT} />
    </div>
  );
}

export function NetworkSection({
  client,
  go,
  tick,
  saveFile = defaultSaveFile,
}: {
  client: NetworkClient;
  go: (next: string) => void;
  /** useProfileReads' tick: 0 reads nothing yet, and each new value reads again. */
  tick: number;
  saveFile?: SaveFile;
}) {
  const [view, setView] = useState<SelfNetworkView | null>(null);
  const latest = useRef(0);
  const read = useCallback(() => {
    const seq = ++latest.current;
    client.getMine().then(
      (v) => seq === latest.current && setView(v),
      // A failed read shows no section, so nothing here can be written.
      () => seq === latest.current && setView(null),
    );
  }, [client]);
  useEffect(() => {
    const seqs = latest;
    // The page's first profile read has not ended: read after it.
    if (tick === 0) return;
    read();
    return () => {
      seqs.current++;
    };
  }, [read, tick]);
  if (!view || (!view.offer.password && !view.offer.certificates)) return null;
  return (
    <section style={{ marginBottom: 24 }}>
      <SectionLabel id={NETWORK_ID}>NETWORK</SectionLabel>
      {view.offer.password && <PasswordPart set={view.passwordSet} client={client} go={go} />}
      {view.offer.certificates && <CertificatesPart view={view} client={client} go={go} saveFile={saveFile} reread={read} />}
    </section>
  );
}
