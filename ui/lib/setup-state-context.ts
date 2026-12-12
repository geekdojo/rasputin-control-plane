'use client';

import { createContext, useContext } from 'react';
import type { SetupState } from './types';

// Lets a page hand the signed-in layout the setup state a write returned, so
// the side nav (Firewall hidden in "Join my existing network") and the top
// bar's cluster name follow a deployment-mode change or a rename at once,
// with no reload and no re-fetch (geekdojo/geekdojo-brain#242).
//
// The layout owns the state; a page changes it only through publish. The
// default is a no-op, so a page rendered outside the layout publishes
// nothing, the same contract as lib/firewall-state-context.ts.
export const SetupStateContext = createContext<{ publish: (s: SetupState) => void }>({
  publish: () => {},
});

export function usePublishSetupState(): (s: SetupState) => void {
  return useContext(SetupStateContext).publish;
}
