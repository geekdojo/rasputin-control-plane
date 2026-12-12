'use client';

// Shared building blocks for the ported "Cluster Node Management" design.
// Mission-control aesthetic: navy panels, JetBrains Mono, uppercase tracked
// labels, hairline borders, Pantone 172 C accent. Screens stay inline-styled;
// these keep the common pieces consistent across pages.

import { Check, ChevronDown, Copy, ExternalLink, X } from 'lucide-react';
import Link from 'next/link';
import { usePathname } from 'next/navigation';
import type { CSSProperties, ElementType, ReactNode } from 'react';
import { forwardRef, useEffect, useRef, useState } from 'react';
import { ModalPortal, useModalChrome } from './modal';
import { ACCENT, accentA, DIM, MONO } from './ui-theme';

export const PANEL = 'var(--rasp-panel)';
export const HAIR = 'rgba(var(--rasp-fg-rgb),0.18)';
export const HAIR_SOFT = 'rgba(var(--rasp-fg-rgb),0.1)';
export const FG = 'var(--rasp-fg)';
export { DIM };

export function PageShell({ children }: { children: ReactNode }) {
  return (
    <div style={{ flex: 1, display: 'flex', flexDirection: 'column', overflow: 'hidden', fontFamily: MONO }}>
      {children}
    </div>
  );
}

export function PageHeader({
  icon: Icon,
  title,
  right,
}: {
  icon?: ElementType;
  title: ReactNode;
  right?: ReactNode;
}) {
  return (
    <div
      style={{
        display: 'flex',
        alignItems: 'center',
        gap: 10,
        padding: '14px 20px',
        borderBottom: `1px solid ${HAIR}`,
        flexShrink: 0,
      }}
    >
      {Icon && <Icon size={14} color={ACCENT} />}
      <span style={{ color: FG, fontSize: 11, fontFamily: MONO, letterSpacing: '0.1em' }}>{title}</span>
      {right && <div style={{ marginLeft: 'auto', display: 'flex', alignItems: 'center', gap: 10 }}>{right}</div>}
    </div>
  );
}

export function PageBody({ children, style }: { children: ReactNode; style?: CSSProperties }) {
  return <div style={{ flex: 1, overflowY: 'auto', padding: '16px 20px', ...style }}>{children}</div>;
}

// StatusStrip — the one-line facts strip under a page header (Mesh's login
// server and backend, Accounts' sign-in state, doors and counts). Wraps on a
// narrow screen; the caller supplies the spans.
export function StatusStrip({ children }: { children: ReactNode }) {
  return (
    <div
      style={{
        display: 'flex',
        alignItems: 'center',
        gap: 14,
        flexWrap: 'wrap',
        padding: '8px 20px',
        borderBottom: `1px solid ${HAIR}`,
        flexShrink: 0,
        color: DIM,
        fontSize: 9,
        fontFamily: MONO,
      }}
    >
      {children}
    </div>
  );
}

// Horizontal tab strip for sub-routed domain navigation (firewall, mesh, etc.).
// Renders below PageHeader; each tab is a real Next.js route so the URL stays
// the source of truth (bookmarkable, browser-back works, deep-linkable).
//
// Active-state detection picks the LONGEST href that matches the current
// pathname — so when the overview is at `/firewall` and a sibling at
// `/firewall/port-forwards`, only the more-specific one lights up.
//
// The strip is a labelled <nav> (the side nav is a nav too, and two unlabelled
// navs can't be told apart), the current tab carries aria-current="page", and
// on a narrow screen the strip scrolls sideways and keeps the current tab in
// view. `badge` adds " (n)" to a tab's text when n is above 0; the secondary
// variant is the smaller, untinted strip for tabs nested inside a tab.
export type PageTab = { label: string; href: string; external?: boolean; badge?: number };
export type PageTabsVariant = 'primary' | 'secondary';

export function PageTabs({
  tabs,
  label,
  variant = 'primary',
}: {
  tabs: PageTab[];
  label: string;
  variant?: PageTabsVariant;
}) {
  const pathname = usePathname() ?? '';
  const activeHref = longestMatch(pathname, tabs);
  const navRef = useRef<HTMLElement>(null);
  useEffect(() => {
    navRef.current?.querySelector('[aria-current="page"]')?.scrollIntoView({ block: 'nearest', inline: 'nearest' });
  }, [activeHref]);
  const secondary = variant === 'secondary';
  return (
    <nav
      ref={navRef}
      aria-label={label}
      style={{
        display: 'flex',
        gap: 0,
        padding: secondary ? '0 12px' : '0 20px',
        borderBottom: `1px solid ${secondary ? HAIR_SOFT : HAIR}`,
        flexShrink: 0,
        overflowX: 'auto',
        whiteSpace: 'nowrap',
      }}
    >
      {tabs.map((t) => (
        <Tab key={t.href} tab={t} active={t.href === activeHref} secondary={secondary} />
      ))}
    </nav>
  );
}

function Tab({ tab, active, secondary }: { tab: PageTab; active: boolean; secondary: boolean }) {
  const [hover, setHover] = useState(false);
  const color = active ? ACCENT : tab.external ? DIM : '#a4b3cc';
  const activeBg = secondary ? 'transparent' : accentA(0.06);
  const base: CSSProperties = {
    display: 'inline-flex',
    alignItems: 'center',
    gap: 6,
    padding: secondary ? '6px 10px' : '10px 14px',
    color,
    fontSize: secondary ? 9 : 10,
    fontFamily: MONO,
    letterSpacing: '0.1em',
    background: hover && !active ? 'rgba(var(--rasp-fg-rgb),0.06)' : active ? activeBg : 'transparent',
    borderBottom: active ? `${secondary ? 1 : 2}px solid ${ACCENT}` : `${secondary ? 1 : 2}px solid transparent`,
    textDecoration: 'none',
    cursor: 'pointer',
    transition: 'background 0.15s, color 0.15s',
  };
  const text = tab.badge && tab.badge > 0 ? `${tab.label} (${tab.badge})` : tab.label;
  if (tab.external) {
    return (
      <a
        href={tab.href}
        target="_blank"
        rel="noopener noreferrer"
        style={base}
        onMouseEnter={() => setHover(true)}
        onMouseLeave={() => setHover(false)}
      >
        {text}
        <ExternalLink size={10} />
      </a>
    );
  }
  return (
    <Link
      href={tab.href}
      aria-current={active ? 'page' : undefined}
      style={base}
      onMouseEnter={() => setHover(true)}
      onMouseLeave={() => setHover(false)}
    >
      {text}
    </Link>
  );
}

function longestMatch(pathname: string, tabs: PageTab[]): string | null {
  let best: { href: string; len: number } | null = null;
  for (const t of tabs) {
    if (t.external) continue;
    const matches = pathname === t.href || pathname.startsWith(t.href + '/');
    if (matches && (!best || t.href.length > best.len)) {
      best = { href: t.href, len: t.href.length };
    }
  }
  return best?.href ?? null;
}

// The style constants below are exported because the sign-in theme's CSS is
// generated from them (ui/identity-theme/styles.ts), so the kit stays the one
// source for both surfaces (ui.md §4.2, geekdojo/geekdojo-brain#988).
export const sectionLabelStyle: CSSProperties = {
  color: DIM,
  fontSize: 9,
  fontFamily: MONO,
  letterSpacing: '0.12em',
  padding: '4px 0',
  borderBottom: `1px solid ${HAIR_SOFT}`,
  marginBottom: 10,
};

// `id` makes the label a deep-link anchor. The signed-in layout shows LOADING
// until the session is read, so the anchor is not in the document the browser
// scrolls on arrival: a label whose id the location's hash names scrolls
// itself into view when it mounts.
export function SectionLabel({ children, style, id }: { children: ReactNode; style?: CSSProperties; id?: string }) {
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (id && window.location.hash === `#${id}`) ref.current?.scrollIntoView({ block: 'start' });
  }, [id]);
  return (
    <div ref={ref} id={id} style={{ ...sectionLabelStyle, ...style }}>
      {children}
    </div>
  );
}

export const hintStyle: CSSProperties = { color: DIM, fontSize: 10, fontFamily: MONO, lineHeight: 1.6, margin: 0 };

export function Hint({ children, warn = false, style }: { children: ReactNode; warn?: boolean; style?: CSSProperties }) {
  return <p style={{ ...hintStyle, ...(warn ? { color: '#facc15' } : {}), ...style }}>{children}</p>;
}

// Inline code-ish token for embedding identifiers/paths in hint text.
export function Tok({ children }: { children: ReactNode }) {
  return <span style={{ color: FG }}>{children}</span>;
}

export type BtnVariant = 'primary' | 'default' | 'danger' | 'ghost';

export const BTN_COLORS: Record<BtnVariant, { border: string; bg: string; hover: string; text: string }> = {
  primary: { border: accentA(0.35), bg: accentA(0.08), hover: accentA(0.16), text: ACCENT },
  default: { border: 'rgba(var(--rasp-fg-rgb),0.22)', bg: 'rgba(var(--rasp-fg-rgb),0.04)', hover: 'rgba(var(--rasp-fg-rgb),0.1)', text: FG },
  danger: {
    border: 'rgba(var(--rasp-danger-rgb),0.45)',
    bg: 'rgba(var(--rasp-danger-rgb),0.07)',
    hover: 'rgba(var(--rasp-danger-rgb),0.15)',
    text: 'var(--rasp-danger)',
  },
  ghost: { border: 'transparent', bg: 'transparent', hover: 'rgba(var(--rasp-fg-rgb),0.06)', text: DIM },
};

export function btnStyle(variant: BtnVariant, small: boolean, hover: boolean, disabled: boolean): CSSProperties {
  const c = BTN_COLORS[variant];
  return {
    display: 'inline-flex',
    alignItems: 'center',
    gap: 6,
    padding: small ? '4px 8px' : '6px 12px',
    border: `1px solid ${c.border}`,
    background: !disabled && hover ? c.hover : c.bg,
    color: c.text,
    fontSize: small ? 9 : 10,
    fontFamily: MONO,
    letterSpacing: '0.08em',
    textDecoration: 'none',
    cursor: disabled ? 'not-allowed' : 'pointer',
    opacity: disabled ? 0.4 : 1,
    transition: 'background 0.15s',
    whiteSpace: 'nowrap',
  };
}

/**
 * The sign-in launcher's full-width button look (SIGN IN, CREATE ACCOUNT),
 * with the given border. The bridge's offer on /login wears it too
 * (geekdojo/geekdojo-brain#1005).
 */
export function launcherButton(border: string): CSSProperties {
  return {
    display: 'block',
    textAlign: 'center',
    padding: '10px 14px',
    border: `1px solid ${border}`,
    color: FG,
    fontFamily: MONO,
    fontSize: 11,
    letterSpacing: '0.12em',
    textDecoration: 'none',
  };
}

// The prop list is the full button surface rather than a hand-picked seven.
// It used to be closed, which meant there was no way to give the per-row and
// per-card actions an accessible name: a table of five apps shipped five
// buttons all named exactly "DELETE", so find-by-name is ambiguous and a
// screen reader announces "delete, button" with no object. Callers pass
// aria-label (and anything else a <button> takes) through `rest`.
export type BtnProps = React.ButtonHTMLAttributes<HTMLButtonElement> & {
  variant?: BtnVariant;
  small?: boolean;
};

export const Btn = forwardRef<HTMLButtonElement, BtnProps>(function Btn(
  { variant = 'default', small = false, disabled = false, type = 'button', style, onMouseEnter, onMouseLeave, children, ...rest },
  ref,
) {
  const [hover, setHover] = useState(false);
  return (
    <button
      ref={ref}
      type={type}
      disabled={disabled}
      onMouseEnter={(e) => {
        setHover(true);
        onMouseEnter?.(e);
      }}
      onMouseLeave={(e) => {
        setHover(false);
        onMouseLeave?.(e);
      }}
      style={{ ...btnStyle(variant, small, hover, disabled), ...style }}
      {...rest}
    >
      {children}
    </button>
  );
});

// LinkBtn — a real link wearing the button styling. A <button> nested inside
// an <a> is invalid HTML and produces two overlapping nodes in the a11y tree
// (the agent gets a ref for the button, activating it navigates nowhere), and
// window.open() from an onClick is worse: Chrome's popup blocker wants
// transient user activation, which a synthetic click doesn't carry, so the
// call is silently dropped. Both cases become this.
export type LinkBtnProps = React.AnchorHTMLAttributes<HTMLAnchorElement> & {
  href: string;
  /** Opens in a new tab with rel="noopener noreferrer"; skips client routing. */
  external?: boolean;
  variant?: BtnVariant;
  small?: boolean;
};

export function LinkBtn({
  href,
  external = false,
  variant = 'default',
  small = false,
  style,
  onMouseEnter,
  onMouseLeave,
  children,
  ...rest
}: LinkBtnProps) {
  const [hover, setHover] = useState(false);
  const handlers = {
    onMouseEnter: (e: React.MouseEvent<HTMLAnchorElement>) => {
      setHover(true);
      onMouseEnter?.(e);
    },
    onMouseLeave: (e: React.MouseEvent<HTMLAnchorElement>) => {
      setHover(false);
      onMouseLeave?.(e);
    },
  };
  const css = { ...btnStyle(variant, small, hover, false), ...style };
  if (external) {
    return (
      <a href={href} target="_blank" rel="noopener noreferrer" style={css} {...handlers} {...rest}>
        {children}
      </a>
    );
  }
  return (
    <Link href={href} style={css} {...handlers} {...rest}>
      {children}
    </Link>
  );
}

// Legacy clipboard fallback for NON-secure contexts. navigator.clipboard is
// only exposed over HTTPS or localhost, so on the pre-CA-install /trust page
// (served over plain http://rasputin.local) it's undefined and the async API
// throws. The hidden-textarea + execCommand('copy') path still works over
// plain HTTP — deprecated but universally supported, and this is exactly the
// one surface we're guaranteed to be non-secure on.
function legacyCopy(text: string): boolean {
  try {
    const ta = document.createElement('textarea');
    ta.value = text;
    ta.setAttribute('readonly', '');
    ta.style.position = 'fixed';
    ta.style.top = '-9999px';
    ta.style.opacity = '0';
    document.body.appendChild(ta);
    ta.select();
    const ok = document.execCommand('copy');
    document.body.removeChild(ta);
    return ok;
  } catch {
    return false;
  }
}

// Copy-to-clipboard button. Drop this next to ANY value the user is meant
// to copy (auth keys, install commands, sample JSON, IDs). Shows a transient
// "COPIED" state with a check icon. Uses the modern Clipboard API when it's
// available and falls back to execCommand when it isn't (non-secure context —
// the /trust page) or when it rejects; only surfaces "FAILED" if BOTH fail.
export function CopyButton({
  value,
  label = 'COPY',
  title,
  small = true,
  ariaLabel,
}: {
  value: string;
  label?: string;
  title?: string;
  small?: boolean;
  /** What is being copied — two COPY buttons in one drawer are otherwise indistinguishable by name. */
  ariaLabel?: string;
}) {
  const [state, setState] = useState<'idle' | 'copied' | 'failed'>('idle');

  async function handle() {
    let ok = false;
    try {
      if (navigator.clipboard?.writeText) {
        await navigator.clipboard.writeText(value);
        ok = true;
      }
    } catch {
      ok = false; // secure API present but rejected — try the legacy path
    }
    if (!ok) ok = legacyCopy(value);
    if (ok) {
      setState('copied');
      setTimeout(() => setState('idle'), 1500);
    } else {
      setState('failed');
      setTimeout(() => setState('idle'), 2500);
    }
  }

  const Icon = state === 'copied' ? Check : Copy;
  const text = state === 'copied' ? 'COPIED' : state === 'failed' ? 'FAILED' : label;
  const variant: BtnVariant = state === 'failed' ? 'danger' : state === 'copied' ? 'primary' : 'default';
  return (
    <Btn
      variant={variant}
      small={small}
      onClick={handle}
      title={title ?? 'Copy to clipboard'}
      aria-label={ariaLabel}
    >
      <Icon size={small ? 10 : 12} /> {text}
    </Btn>
  );
}

// Click-to-flip ON/OFF pill — used for the per-row enable/disable toggle on
// intent tables (firewall rules, port forwards, mesh keys, etc.). Renders as
// a button so it announces as actionable to AT.
//
// Same open prop list as Btn, and for the same reason: its whole label is
// "ON"/"OFF", so the LAN-exposure and consent toggles announced identically
// with nothing saying what they govern. Callers pass aria-label through.
export type EnabledToggleProps = Omit<React.ButtonHTMLAttributes<HTMLButtonElement>, 'onToggle'> & {
  enabled: boolean;
  onToggle: () => void;
};

export function EnabledToggle({ enabled, onToggle, title, style, onMouseEnter, onMouseLeave, ...rest }: EnabledToggleProps) {
  const [hover, setHover] = useState(false);
  const color = enabled ? '#4ade80' : DIM;
  return (
    <button
      type="button"
      onClick={onToggle}
      onMouseEnter={(e) => {
        setHover(true);
        onMouseEnter?.(e);
      }}
      onMouseLeave={(e) => {
        setHover(false);
        onMouseLeave?.(e);
      }}
      title={title ?? (enabled ? 'Click to disable' : 'Click to enable')}
      {...rest}
      style={{
        display: 'inline-flex',
        alignItems: 'center',
        gap: 5,
        padding: '3px 7px',
        border: `1px solid ${color}`,
        background: hover ? 'rgba(255,255,255,0.06)' : 'rgba(255,255,255,0.03)',
        color,
        fontSize: 9,
        fontFamily: MONO,
        letterSpacing: '0.08em',
        cursor: 'pointer',
        transition: 'background 0.15s',
        ...style,
      }}
    >
      <span
        style={{
          width: 6,
          height: 6,
          borderRadius: '50%',
          background: color,
          display: 'inline-block',
        }}
      />
      {enabled ? 'ON' : 'OFF'}
    </button>
  );
}

// Status pill — colored text + border, neutral translucent fill (works for any color).
// `title` is optional and renders as the native tooltip — for a badge whose
// label is necessarily terse (DEGRADED) but whose cause the operator needs.
export function Badge({ color = DIM, children, title }: { color?: string; children: ReactNode; title?: string }) {
  return (
    <span
      title={title}
      style={{
        display: 'inline-block',
        padding: '2px 7px',
        border: `1px solid ${color}`,
        color,
        background: 'rgba(255,255,255,0.03)',
        fontSize: 9,
        fontFamily: MONO,
        letterSpacing: '0.08em',
        whiteSpace: 'nowrap',
      }}
    >
      {children}
    </span>
  );
}

export const fieldStyle: CSSProperties = {
  background: 'var(--rasp-field-bg)',
  border: `1px solid ${HAIR}`,
  color: FG,
  fontFamily: MONO,
  fontSize: 11,
  padding: '7px 9px',
};

// `ref` is declared explicitly rather than left to the spread. React 19 passes
// ref to function components as an ordinary prop, so it already reached the
// <input>; what was missing was the TYPE, which made an uncontrolled field
// (the archive passphrase — see components/storage/ClaimTargetDrawer.tsx, where
// keeping the characters out of React state is the point) a type error at the
// call site for no reason.
export function Input(
  props: React.InputHTMLAttributes<HTMLInputElement> & { ref?: React.Ref<HTMLInputElement> },
) {
  const { style, className, ...rest } = props;
  return <input className={`rasp-field ${className ?? ''}`} style={{ ...fieldStyle, ...style }} {...rest} />;
}

export function Textarea(props: React.TextareaHTMLAttributes<HTMLTextAreaElement>) {
  const { style, className, ...rest } = props;
  return (
    <textarea
      className={`rasp-field ${className ?? ''}`}
      style={{ ...fieldStyle, resize: 'vertical', lineHeight: 1.5, ...style }}
      {...rest}
    />
  );
}

// appearance:none suppresses the OS-native select chrome (which ignores the
// theme); the chevron is drawn by us so it follows --rasp-dim. paddingRight
// stays after the caller's style spread so custom padding can't crowd it.
export function Select(props: React.SelectHTMLAttributes<HTMLSelectElement>) {
  const { style, className, children, ...rest } = props;
  return (
    <span style={{ position: 'relative', display: 'inline-flex' }}>
      <select
        className={`rasp-field ${className ?? ''}`}
        style={{
          ...fieldStyle,
          appearance: 'none',
          WebkitAppearance: 'none',
          MozAppearance: 'none',
          cursor: 'pointer',
          width: '100%',
          ...style,
          paddingRight: 24,
        }}
        {...rest}
      >
        {children}
      </select>
      <ChevronDown
        size={11}
        style={{ position: 'absolute', right: 7, top: '50%', transform: 'translateY(-50%)', pointerEvents: 'none', color: DIM }}
      />
    </span>
  );
}

// Drawer — a right-side slide-over panel with a header (icon + title + close)
// and a scrollable body. Used for catalog install and app detail. The caller
// supplies the body (usually a scroll region + a pinned footer). Mounted only
// while open, so `open` is constant true from useModalChrome's point of view.
//
// The modal semantics (Escape, inert background, scroll lock, focus move and
// restore) live in useModalChrome — see components/modal.tsx for why a scrim
// on its own was actively breaking the page behind it.
export function Drawer({
  title,
  icon,
  onClose,
  children,
}: {
  title: string;
  icon?: string;
  onClose: () => void;
  children: ReactNode;
}) {
  const { initialFocusRef } = useModalChrome({ open: true, onClose });
  return (
    <ModalPortal>
      {/* aria-hidden on the scrim: it is a click target, not content, and it
          would otherwise sit in the AX tree as an unnamed group wrapping the
          dialog. */}
      <div
        onClick={onClose}
        aria-hidden
        style={{ position: 'fixed', inset: 0, background: 'rgba(0,0,0,0.5)', zIndex: 50 }}
      />
      <div
        role="dialog"
        aria-modal="true"
        aria-label={title}
        style={{
          position: 'fixed',
          top: 0,
          right: 0,
          bottom: 0,
          width: 'min(560px, 92vw)',
          background: 'var(--rasp-bg)',
          borderLeft: `1px solid ${HAIR}`,
          display: 'flex',
          flexDirection: 'column',
          fontFamily: MONO,
          zIndex: 51,
        }}
      >
        <div style={{ display: 'flex', alignItems: 'center', gap: 10, padding: '14px 20px', borderBottom: `1px solid ${HAIR}` }}>
          {icon && <span style={{ fontSize: 18 }}>{icon}</span>}
          <span style={{ color: FG, fontSize: 12, letterSpacing: '0.06em' }}>{title}</span>
          <button
            ref={initialFocusRef as React.RefObject<HTMLButtonElement | null>}
            type="button"
            onClick={onClose}
            title="Close"
            aria-label="Close"
            style={{ marginLeft: 'auto', background: 'transparent', border: 'none', cursor: 'pointer', color: DIM, display: 'flex' }}
          >
            <X size={16} />
          </button>
        </div>
        {children}
      </div>
    </ModalPortal>
  );
}

// Table cell/header styles shared by the data tables.
export const thStyle: CSSProperties = {
  textAlign: 'left',
  padding: '0 16px 6px 0',
  color: DIM,
  fontSize: 9,
  fontFamily: MONO,
  letterSpacing: '0.1em',
  fontWeight: 500,
  borderBottom: `1px solid ${HAIR_SOFT}`,
};

// Visually hidden but still announced — for a column header whose meaning is
// obvious to a sighted reader from the buttons underneath it, and to nobody
// else. The clip-rect idiom rather than display:none, which removes it from
// the a11y tree too.
export const srOnly: CSSProperties = {
  position: 'absolute',
  width: 1,
  height: 1,
  padding: 0,
  margin: -1,
  overflow: 'hidden',
  clipPath: 'inset(50%)',
  whiteSpace: 'nowrap',
  border: 0,
};

export const tdStyle: CSSProperties = {
  padding: '7px 16px 7px 0',
  color: FG,
  fontSize: 10,
  fontFamily: MONO,
  verticalAlign: 'middle',
};
