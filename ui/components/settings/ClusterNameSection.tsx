'use client';

// NAME on Settings → Cluster: the cluster's name, which the top bar shows on
// every page. Saving publishes the state the api returns to the signed-in
// layout, so the top bar changes at once (geekdojo/geekdojo-brain#242).

import { useEffect, useState } from 'react';
import { Hint, SectionLabel } from '../kit';
import { errorSentence, getSetupState, setInstallName } from '../../lib/api';
import { usePublishSetupState } from '../../lib/setup-state-context';
import { InstallNameForm } from '../InstallNameForm';
import { SECTION } from './routes';

export function ClusterNameSection() {
  const publish = usePublishSetupState();
  const [installName, setName] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);

  useEffect(() => {
    let alive = true;
    getSetupState()
      .then((s) => alive && setName(s.installName))
      .catch((e) => alive && setErr(errorSentence(e, "Rasputin couldn't read the cluster name.")));
    return () => {
      alive = false;
    };
  }, []);

  async function save(name: string) {
    setBusy(true);
    setErr(null);
    try {
      const s = await setInstallName(name);
      setName(s.installName);
      publish(s);
    } catch (e) {
      setErr(errorSentence(e, "The cluster name wasn't saved."));
    } finally {
      setBusy(false);
    }
  }

  return (
    <>
      <SectionLabel id={SECTION.name}>NAME</SectionLabel>
      <Hint style={{ marginBottom: 12 }}>The name of this cluster. It shows at the top of every page.</Hint>
      {installName === null && !err && <Hint>Loading…</Hint>}
      {installName !== null && <InstallNameForm installName={installName} busy={busy} onSave={(n) => void save(n)} />}
      {err && <Hint warn style={{ marginTop: 8 }}>{err}</Hint>}
    </>
  );
}
