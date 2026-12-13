'use client';

import type { ReactNode } from 'react';
import type { CurrentUser } from '../../lib/auth';
import { routeAllowed } from '../../lib/access';
import { HudBackground } from '../HudBackground';
import { TopBar } from '../TopBar';
import { MONO } from '../ui-theme';
import { NoAccess } from './NoAccess';

/**
 * The account shell (geekdojo/geekdojo-brain#1022, ui.md §7): a signed-in
 * person without view. It renders PROFILE at /settings and NoAccess on every
 * other route, never mounting that route's page, and has no side nav, no
 * cluster summary and no first-run banner, so it makes no cluster call. The
 * top bar shows RASPUTIN, the person, and SIGN OUT.
 */
export function AccountShell({
  me,
  path,
  onLogout,
  children,
}: {
  me: CurrentUser;
  path: string;
  onLogout: () => void;
  children: ReactNode;
}) {
  return (
    <div
      style={{
        height: '100vh',
        width: '100%',
        background: 'var(--rasp-bg)',
        display: 'flex',
        flexDirection: 'column',
        fontFamily: MONO,
        overflow: 'hidden',
      }}
    >
      <HudBackground />
      <div style={{ position: 'relative', zIndex: 1, flexShrink: 0 }}>
        <TopBar me={me} onLogout={onLogout} />
      </div>
      <div style={{ position: 'relative', zIndex: 1, flex: 1, display: 'flex', flexDirection: 'column', overflow: 'hidden' }}>
        {routeAllowed(me, path) ? children : <NoAccess />}
      </div>
    </div>
  );
}
