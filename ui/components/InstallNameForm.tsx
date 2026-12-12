'use client';

// The cluster-name form, shared by the first-run wizard's name step and
// Settings → Cluster's NAME section, so the two ask the same question the same
// way (geekdojo/geekdojo-brain#1019). The parent owns the save.

import { useState } from 'react';
import { Btn, Input } from './kit';

export function InstallNameForm({
  installName,
  busy,
  onSave,
}: {
  installName: string;
  busy: boolean;
  onSave: (name: string) => void;
}) {
  // Follows installName when the server value changes, but keeps whatever
  // the operator has typed in between. Adjusted during render rather than from
  // an effect — see React's "a prop changed and state must follow it"; from an
  // effect this was a synchronous setState on entry (set-state-in-effect).
  const [name, setName] = useState(installName);
  const [appliedName, setAppliedName] = useState(installName);
  if (appliedName !== installName) {
    setAppliedName(installName);
    setName(installName);
  }

  function submit(e: React.FormEvent) {
    e.preventDefault();
    onSave(name);
  }

  return (
    <form onSubmit={submit} style={{ display: 'flex', gap: 8 }}>
      <Input
        placeholder="rasputin-home"
        aria-label="Cluster name"
        value={name}
        onChange={(e) => setName(e.target.value)}
        disabled={busy}
        style={{ flex: 1, maxWidth: 280 }}
      />
      <Btn type="submit" variant="primary" disabled={busy || !name.trim()}>
        {busy ? 'SAVING…' : 'SAVE'}
      </Btn>
    </form>
  );
}
