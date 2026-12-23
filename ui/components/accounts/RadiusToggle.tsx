'use client';

// "Enable RADIUS" on SIGN-IN POLICY (geekdojo/geekdojo-brain#1047; Bryce,
// 2026-12-20 and 2026-12-22): the one place RADIUS is turned on and off.
// It is off by default and shows the api's enabled. Turning it on submits
// radius.enable with no warning, since the server asks for none. Turning it
// off while RADIUS is enabled first shows the api's one warning
// (disableWarning, radius.DisableWarning) and submits radius.disable on
// CONFIRM. Beside it, a plain link to the docs page on what RADIUS exposes.
// While RADIUS can't be read, the block shows the api's sentence and no
// switch (ERR-CLOSED, F-1047-04).

import { useState } from 'react';
import { ConfirmModal } from '../ConfirmModal';
import { DIM, EnabledToggle, FG, Hint } from '../kit';
import { ACCENT, MONO } from '../ui-theme';
import { RadiusJobOutcome, useRadius, useRadiusJob } from './radiusState';

/** The docs page on what RADIUS exposes on a network (rasputin-site PR 125). */
export const RADIUS_DOCS_HREF = 'https://rasputin.geekdojo.com/docs/what-radius-exposes-on-your-network/';
export const RADIUS_DOCS_LINK = 'What RADIUS exposes on your network →';
export const RADIUS_LINE = 'Wi-Fi and network gear sign in with Rasputin accounts.';

export function RadiusToggle() {
  const { data, error, provided } = useRadius();
  const job = useRadiusJob();
  const [confirming, setConfirming] = useState(false);
  if (!provided) return null;
  const on = data?.enabled === true;
  const toggle = () => {
    if (on) setConfirming(true);
    else void job.run('radius.enable', {});
  };
  return (
    <section data-radius style={{ marginTop: 20, fontFamily: MONO }}>
      <div style={{ display: 'flex', gap: 16, alignItems: 'center', flexWrap: 'wrap' }}>
        <span style={{ color: DIM, minWidth: 170, fontSize: 9, letterSpacing: '0.1em' }}>RADIUS</span>
        {error && <Hint warn>{error}</Hint>}
        {data && (
          <>
            <EnabledToggle enabled={on} onToggle={toggle} disabled={job.busy} aria-label="Enable RADIUS" />
            <span style={{ color: FG, fontSize: 11 }}>Enable RADIUS</span>
          </>
        )}
        {(data || error) && (
          <a href={RADIUS_DOCS_HREF} target="_blank" rel="noopener noreferrer" style={{ color: ACCENT, fontSize: 10 }}>
            {RADIUS_DOCS_LINK}
          </a>
        )}
      </div>
      {data && <Hint style={{ marginLeft: 186, marginTop: 4 }}>{RADIUS_LINE}</Hint>}
      <RadiusJobOutcome job={job} />
      {confirming && data?.disableWarning && (
        <ConfirmModal
          title="DISABLE RADIUS"
          message={data.disableWarning}
          confirmLabel="CONFIRM"
          danger
          onConfirm={() => {
            setConfirming(false);
            void job.run('radius.disable', {});
          }}
          onCancel={() => setConfirming(false)}
        />
      )}
    </section>
  );
}
