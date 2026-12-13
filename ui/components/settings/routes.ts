import type { PageTab } from '../kit';

// The Settings tabs and the anchor of every section on them, in one place
// (geekdojo/geekdojo-brain#1019). Each section's SectionLabel takes its id
// from SECTION, and every in-app link into Settings is built by settingsHref,
// so a link can only name a tab and an anchor that exist. The tab list is the
// same in every build: no flag or environment variable adds a tab, so no tab
// can render without content. Profile is not a tab: it is its own page,
// /profile (geekdojo/geekdojo-brain#319), and /settings itself goes on to
// CLUSTER.

export const SECTION = {
  people: 'people',
  name: 'name',
  deploymentMode: 'deployment-mode',
  networkDNS: 'network-dns',
  metricsAndLogs: 'metrics-and-logs',
  consoleRootPassword: 'console-root-password',
  sshKey: 'ssh-key',
  bmc: 'bmc',
} as const;

const TABS = {
  accounts: { label: 'ACCOUNTS', href: '/settings/accounts', anchors: [SECTION.people] },
  cluster: {
    label: 'CLUSTER',
    href: '/settings/cluster',
    anchors: [SECTION.name, SECTION.deploymentMode, SECTION.networkDNS, SECTION.metricsAndLogs],
  },
  'node-access': {
    label: 'NODE ACCESS',
    href: '/settings/node-access',
    anchors: [SECTION.consoleRootPassword, SECTION.sshKey, SECTION.bmc],
  },
} as const;

export type SettingsTab = keyof typeof TABS;
export type SettingsAnchor<T extends SettingsTab> = (typeof TABS)[T]['anchors'][number];

export const SETTINGS_TABS: PageTab[] = Object.values(TABS).map(({ label, href }) => ({ label, href }));

/** Each tab's href, mapped to the anchor ids of the sections it holds. */
export const SETTINGS_SECTIONS: Readonly<Record<string, readonly string[]>> = Object.fromEntries(
  Object.values(TABS).map(({ href, anchors }) => [href, anchors]),
);

/** The link to a Settings tab, and to one of its sections when anchor is given. */
export function settingsHref<T extends SettingsTab>(tab: T, anchor?: SettingsAnchor<T>): string {
  const href = TABS[tab].href;
  return anchor ? `${href}#${anchor}` : href;
}
