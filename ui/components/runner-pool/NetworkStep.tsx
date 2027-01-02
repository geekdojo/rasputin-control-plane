'use client';

import { useState } from 'react';
import { errorSentence } from '../../lib/api';
import { networkBody, networkSaveLabel, type NetworkForm, type SetupAccess } from '../../lib/runner-pool';
import type { RunnerPoolView } from '../../lib/types';
import { Badge, Btn, DIM, EnabledToggle, FG, Hint, SectionLabel } from '../kit';
import { jobFailure, type RunOwnerJob } from './jobs';

// The pool page's Network section (geekdojo/geekdojo-brain#1233): what a job
// on a node may reach. Every switch starts off; turning one on shows what it opens, and
// Home its warnings, inline. SAVE, whose label names what it turns on, is the
// one click, and the acknowledgement the api requires for Home.

const SWITCHES: { key: 'home' | 'mesh' | 'console'; label: string }[] = [
  { key: 'home', label: 'HOME NETWORK' },
  { key: 'mesh', label: 'MESH' },
  { key: 'console', label: 'CONSOLE' },
];

export function NetworkStep({
  appId,
  view,
  access,
  runJob,
  onChanged,
}: {
  appId: string;
  view: RunnerPoolView;
  access: SetupAccess;
  runJob: RunOwnerJob;
  onChanged: () => void;
}) {
  const stored = view.reach;
  const [form, setForm] = useState<NetworkForm>({
    home: stored.home,
    mesh: stored.mesh,
    console: stored.console,
    egressMode: stored.egressMode || 'github',
  });
  const [busy, setBusy] = useState(false);
  const [note, setNote] = useState<{ text: string; warn: boolean } | null>(null);

  async function submit() {
    setBusy(true);
    setNote(null);
    try {
      const job = await runJob('runner_pool.set_network', networkBody(appId, stored, form));
      const failed = jobFailure(job);
      setNote(failed ? { text: failed, warn: true } : { text: 'The network settings were saved.', warn: false });
      if (!failed) onChanged();
    } catch (e) {
      setNote({ text: errorSentence(e, 'The network settings could not be saved.'), warn: true });
    } finally {
      setBusy(false);
    }
  }

  return (
    <section>
      <SectionLabel>NETWORK</SectionLabel>
      <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
        {SWITCHES.map(({ key, label }) => {
          const exposure = (view.switchExposures ?? []).find((x) => x.switch === key);
          return (
            <div key={key}>
              <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
                <EnabledToggle
                  enabled={form[key]}
                  disabled={!access.network || busy}
                  onToggle={() => setForm({ ...form, [key]: !form[key] })}
                  aria-label={`${label} ${form[key] ? 'on' : 'off'}`}
                />
                <span style={{ color: FG, fontSize: 10 }}>{label}</span>
              </div>
              {form[key] && exposure && (
                <div style={{ marginTop: 4 }}>
                  <Hint>{exposure.opens}</Hint>
                  <Hint>{exposure.dns}</Hint>
                </div>
              )}
              {key === 'home' && form.home && (
                <ul data-warnings="home" style={{ margin: '4px 0 0', paddingLeft: 16, color: '#facc15', fontSize: 10 }}>
                  {(view.homeNetworkWarnings ?? []).map((w) => (
                    <li key={w}>{w}</li>
                  ))}
                </ul>
              )}
            </div>
          );
        })}
        <fieldset style={{ border: 'none', margin: 0, padding: 0 }}>
          <legend style={{ color: DIM, fontSize: 10, marginBottom: 4 }}>EGRESS</legend>
          {(view.egressModes ?? []).map((m) => (
            <label key={m.mode} style={{ display: 'flex', gap: 8, alignItems: 'flex-start', marginBottom: 6 }}>
              <input
                type="radio"
                name="egress"
                aria-label={`Egress ${m.mode}`}
                value={m.mode}
                checked={form.egressMode === m.mode}
                disabled={!access.network || busy}
                onChange={() => setForm({ ...form, egressMode: m.mode })}
              />
              <span>
                <span style={{ color: FG, fontSize: 10 }}>{m.mode.toUpperCase()}</span>{' '}
                {m.recommended && <Badge color="#4ade80">RECOMMENDED</Badge>}
                <Hint>{m.reaches}</Hint>
              </span>
            </label>
          ))}
        </fieldset>
      </div>
      {access.network && (
        <Btn variant="primary" small disabled={busy} onClick={submit} style={{ marginTop: 10 }}>
          {networkSaveLabel(stored, form)}
        </Btn>
      )}
      {note && (
        <Hint warn={note.warn} style={{ marginTop: 6 }}>
          {note.text}
        </Hint>
      )}
    </section>
  );
}
