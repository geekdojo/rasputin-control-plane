'use client';

import { Cpu } from 'lucide-react';
import { useEffect, useState } from 'react';
import { getRunnerPool } from '../../lib/api';
import { poolPageHref, setupLinkShown } from '../../lib/runner-pool';
import { LinkBtn, SectionLabel } from '../kit';

// The Apps drawer's way to a runner pool's page (geekdojo/geekdojo-brain#1233).
// Whether it shows comes from the app's own runner pool read, a grant or a
// pool, never from the catalog tile, so it survives a tile that changed or
// went away (F-1233-05).
export function RunnerPoolLink({ appId, appName, read = getRunnerPool }: { appId: string; appName: string; read?: typeof getRunnerPool }) {
  const [shown, setShown] = useState(false);
  useEffect(() => {
    let live = true;
    read(appId).then(
      (v) => live && setShown(setupLinkShown(v)),
      () => live && setShown(false),
    );
    return () => {
      live = false;
    };
  }, [appId, read]);
  if (!shown) return null;
  return (
    <div>
      <SectionLabel>RUNNER POOL</SectionLabel>
      <LinkBtn href={poolPageHref(appId)} small aria-label={`Runner pool page for ${appName}`}>
        <Cpu size={10} /> RUNNER POOL
      </LinkBtn>
    </div>
  );
}
