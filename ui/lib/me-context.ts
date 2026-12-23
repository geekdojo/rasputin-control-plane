'use client';

import { createContext, useContext } from 'react';
import type { CurrentUser } from './auth';

// The signed-in person, as the signed-in layout last read it from
// GET /api/auth/me, for the pages and layouts under it that render by
// operation (lib/access.ts; geekdojo/geekdojo-brain#1022, #1285).
//
// The layout owns it. The default is null, so anything rendered outside
// the layout sees no operation and shows nothing that needs one
// (ERR-CLOSED), the same shape as lib/setup-state-context.ts.
export const MeContext = createContext<CurrentUser | null>(null);

export function useMe(): CurrentUser | null {
  return useContext(MeContext);
}
