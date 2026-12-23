// SC-ID-UI 2 (geekdojo/geekdojo-brain#1029, TC-1029-31): what a person reads
// about signing out names no part of the identity service and never says
// "signed out of all apps", which is not true of every app.
import assert from 'node:assert/strict';

const VENDOR_WORDS = ['signed out of all apps', 'Keycloak', 'PostgreSQL', 'FreeRADIUS', 'Headscale', 'Java'];

export function assertVendorNeutral(text: string): void {
  for (const w of VENDOR_WORDS) assert.ok(!text.toLowerCase().includes(w.toLowerCase()), `the page names ${w}: ${text}`);
}
