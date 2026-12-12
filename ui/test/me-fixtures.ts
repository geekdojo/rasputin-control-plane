// The me bodies GET /api/auth/me answers per role: the capability lists are
// api/internal/authz/capability.go's bundles, as authz.For returns them
// (geekdojo/geekdojo-brain#1022).

import type { CurrentUser } from '../lib/auth';

export const ADMIN_CAPS = ['view', 'apps', 'apps.host', 'updates', 'secrets', 'nodes', 'firewall', 'mesh', 'bmc', 'iam', 'system', 'self'];
export const OPERATOR_CAPS = ['view', 'apps', 'updates', 'secrets', 'self'];
export const VIEWER_CAPS = ['view', 'self'];

export const ME_ADMIN: CurrentUser = { sub: 's-admin', name: 'ada', roles: ['admin'], capabilities: ADMIN_CAPS, role: 'admin' };
export const ME_OPERATOR: CurrentUser = { sub: 's-op', name: 'otto', roles: ['operator'], capabilities: OPERATOR_CAPS, role: 'operator' };
export const ME_VIEWER: CurrentUser = { sub: 's-viewer', name: 'vera', roles: ['viewer'], capabilities: VIEWER_CAPS, role: 'viewer' };
export const ME_NONE: CurrentUser = { sub: 's-none', name: 'nell', roles: [], capabilities: ['self'], role: null };
