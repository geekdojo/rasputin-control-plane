'use client';

import {
  BarChart2,
  Bell,
  ClipboardList,
  Database,
  GitBranch,
  LayoutDashboard,
  LayoutGrid,
  Settings,
  ShieldAlert,
  Store,
  Zap,
} from 'lucide-react';
import Link from 'next/link';
import { usePathname } from 'next/navigation';
import type { ElementType } from 'react';
import { ACCENT, accentA, MONO } from './ui-theme';

interface NavItem {
  icon: ElementType;
  label: string;
  href: string;
}

// Primary nav. Every item is a built section with its own route: IAM left
// when Accounts arrived as a Settings tab (geekdojo/geekdojo-brain#1020, C21).
const NAV: NavItem[] = [
  { icon: LayoutGrid, label: 'Nodes', href: '/' },
  { icon: LayoutDashboard, label: 'Apps', href: '/apps' },
  { icon: Store, label: 'App Catalog', href: '/app-catalog' },
  { icon: BarChart2, label: 'Metrics', href: '/metrics' },
  // Lit up by design/storage.md §4.8: "the sidebar already carries a Storage
  // nav item, present but disabled pending its subsystem … target selection is
  // the work that lights Storage up."
  { icon: Database, label: 'Storage', href: '/storage' },
  { icon: ShieldAlert, label: 'Firewall', href: '/firewall' },
  { icon: GitBranch, label: 'Mesh', href: '/mesh' },
  { icon: Zap, label: 'Updates', href: '/updates' },
  { icon: ClipboardList, label: 'Tasks', href: '/tasks' },
];

const BOTTOM: NavItem[] = [
  { icon: Bell, label: 'Alerts', href: '/alerts' },
  { icon: Settings, label: 'Settings', href: '/settings' },
];

function isActive(pathname: string, href: string): boolean {
  if (href === '/') return pathname === '/';
  return pathname === href || pathname.startsWith(href + '/');
}

/**
 * The Settings link's accessible name: the waiting count rides in it, so a
 * screen reader hears what the dot shows (ui.md §1.3).
 */
export function settingsLabel(waiting: number): string {
  return `Settings, ${waiting} ${waiting === 1 ? 'person' : 'people'} waiting`;
}

function NavButton({ item, active, waiting }: { item: NavItem; active: boolean; waiting?: number | null }) {
  const Icon = item.icon;
  const waitingLabel = typeof waiting === 'number' && waiting > 0 ? settingsLabel(waiting) : undefined;

  const base = {
    position: 'relative',
    width: 48,
    height: 48,
    display: 'flex',
    alignItems: 'center',
    justifyContent: 'center',
    background: active ? accentA(0.12) : 'transparent',
    borderLeft: active ? `2px solid ${ACCENT}` : '2px solid transparent',
    borderTop: 'none',
    borderRight: 'none',
    borderBottom: 'none',
    cursor: 'pointer',
    transition: 'background 0.15s, border-color 0.15s',
  } as const;

  const color = active ? ACCENT : 'var(--rasp-dim)';

  const hoverOn = (el: HTMLElement) => {
    if (!active) el.style.background = 'rgba(var(--rasp-fg-rgb),0.06)';
  };
  const hoverOff = (el: HTMLElement) => {
    if (!active) el.style.background = 'transparent';
  };

  return (
    <Link
      href={item.href}
      title={item.label}
      aria-label={waitingLabel}
      style={{ ...base, textDecoration: 'none' }}
      onMouseEnter={(e) => hoverOn(e.currentTarget)}
      onMouseLeave={(e) => hoverOff(e.currentTarget)}
    >
      <Icon size={18} color={color} />
      {waitingLabel && (
        <span
          data-waiting-dot=""
          aria-hidden="true"
          style={{
            position: 'absolute',
            top: 12,
            right: 12,
            width: 6,
            height: 6,
            borderRadius: '50%',
            background: ACCENT,
          }}
        />
      )}
    </Link>
  );
}

// waiting is the number of people waiting for access, which only the
// console shell reads, and only for a person who may open ACCOUNTS: above
// 0 it puts a dot on the Settings icon and the count in that link's name.
//
// hideFirewall drops the Firewall section entirely — set in "LAN peer" mode
// (setup.mode === 'lan_peer'), where the existing router firewalls and
// Rasputin has no firewall job, so WAN/rule/port-forward tabs would only
// invite configuration for a device that can't act on it.
export function SideNav({ hideFirewall = false, waiting = null }: { hideFirewall?: boolean; waiting?: number | null }) {
  const pathname = usePathname() ?? '/';
  const nav = hideFirewall ? NAV.filter((item) => item.label !== 'Firewall') : NAV;

  return (
    <nav
      style={{
        width: 48,
        background: 'var(--rasp-bg)',
        borderRight: '1px solid rgba(var(--rasp-fg-rgb),0.18)',
        display: 'flex',
        flexDirection: 'column',
        alignItems: 'center',
        paddingTop: 8,
        paddingBottom: 8,
        flexShrink: 0,
        fontFamily: MONO,
      }}
    >
      <div style={{ flex: 1, display: 'flex', flexDirection: 'column', gap: 2, width: '100%' }}>
        {nav.map((item) => (
          <NavButton key={item.label} item={item} active={isActive(pathname, item.href)} />
        ))}
      </div>
      <div style={{ display: 'flex', flexDirection: 'column', gap: 2, width: '100%' }}>
        {BOTTOM.map((item) => (
          <NavButton
            key={item.label}
            item={item}
            active={isActive(pathname, item.href)}
            waiting={item.href === '/settings' ? waiting : null}
          />
        ))}
      </div>
    </nav>
  );
}
