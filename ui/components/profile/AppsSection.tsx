'use client';

// APPS (geekdojo/geekdojo-brain#1029, Identity 7.5): the apps the person signs
// in to with their Rasputin account, each with what signing out does to it, in
// the api's own sentences. Nothing renders for a person with no such app.

import { useEffect, useState } from 'react';
import { fetchMyApps, type MyApp } from '../../lib/app-sso';
import { FG, Hint, SectionLabel } from '../kit';
import { MONO } from '../ui-theme';

const READ_FAILED = 'Your apps could not be read. Reload the page to try again.';

export function AppsSection() {
  const [apps, setApps] = useState<MyApp[] | null>(null);
  const [failed, setFailed] = useState(false);

  useEffect(() => {
    let live = true;
    fetchMyApps()
      .then((a) => {
        if (live) setApps(a);
      })
      .catch(() => {
        if (live) setFailed(true);
      });
    return () => {
      live = false;
    };
  }, []);

  if (failed) {
    return (
      <section style={{ marginBottom: 24 }}>
        <SectionLabel id="apps">APPS</SectionLabel>
        <Hint warn>{READ_FAILED}</Hint>
      </section>
    );
  }
  if (!apps || apps.length === 0) return null;
  return (
    <section style={{ marginBottom: 24 }}>
      <SectionLabel id="apps">APPS</SectionLabel>
      <ul style={{ listStyle: 'none', margin: 0, padding: 0 }}>
        {apps.map((a) => (
          <li key={a.name} style={{ marginBottom: 10 }}>
            <p style={{ color: FG, fontSize: 11, fontFamily: MONO, margin: 0 }}>{a.name}</p>
            {a.signOut.lines.map((line) => (
              <Hint key={line} style={{ marginTop: 2 }}>
                {line}
              </Hint>
            ))}
          </li>
        ))}
      </ul>
    </section>
  );
}
