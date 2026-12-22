'use client';

// The first-install report prompt (geekdojo/geekdojo-brain#1209). After the
// wizard's first Finish, Nodes offers an administrator one choice: open the
// thank-you page on rasputin.geekdojo.com, which counts installs, or skip.
//
// The api only records the choice (onDecide). The page opens from a real
// link the person activates, inside their own click or keypress, so no
// script ever opens a window later and the api never contacts the internet.
// The link carries only the source slug, and no referrer or opener.

import { useCallback, useEffect, useRef, useState } from 'react';
import { X } from 'lucide-react';
import { errorSentence } from '../lib/api';
import type { InstallReportDecision, InstallReportSource } from '../lib/types';
import { ModalPortal, useModalChrome } from './modal';
import { MONO } from './ui-theme';

/** The sources the select offers, in order, with their labels. */
export const INSTALL_REPORT_SOURCES: ReadonlyArray<{ value: InstallReportSource; label: string }> = [
  { value: 'search', label: 'A search engine' },
  { value: 'youtube', label: 'YouTube' },
  { value: 'reddit-forum', label: 'Reddit or a forum' },
  { value: 'social', label: 'Social media' },
  { value: 'directory', label: 'A directory of self-hosted apps' },
  { value: 'friend', label: 'A friend or colleague' },
  { value: 'other', label: 'Somewhere else' },
  { value: 'unknown', label: "I don't remember" },
];

/** The thank-you page for source; a blank answer is `unknown`. */
export function installReportURL(source: InstallReportSource | ''): string {
  return `https://rasputin.geekdojo.com/installed/${source || 'unknown'}/`;
}

export const TITLE = 'Rasputin is ready. Help us count installs?';
export const BODY = 'This opens a thank-you page on rasputin.geekdojo.com, which counts installs.';
export const OPENED = 'Opened the thank-you page on rasputin.geekdojo.com in a new tab.';
export const SAVE_FAILED = "Rasputin couldn't save your choice, so it may ask again the next time you open Nodes.";

// Report and Skip look the same: one class and one style for both.
const ACTION_CLASS = 'first-install-action';
const ACTION_STYLE: React.CSSProperties = {
  display: 'inline-block',
  boxSizing: 'border-box',
  minWidth: 150,
  padding: '7px 16px',
  background: 'transparent',
  border: '1px solid rgba(var(--rasp-fg-rgb),0.35)',
  color: 'var(--rasp-fg)',
  fontSize: 11,
  fontFamily: MONO,
  letterSpacing: '0.08em',
  lineHeight: 1.4,
  textAlign: 'center',
  textDecoration: 'none',
  cursor: 'pointer',
};

const TEXT_STYLE: React.CSSProperties = {
  color: 'var(--rasp-dim)',
  fontSize: 11,
  fontFamily: MONO,
  lineHeight: 1.6,
  margin: 0,
};

// Enter and Space activate both controls the same way: the browser's own key
// activation is prevented, and the control is clicked here, inside the same
// keydown, so Report's navigation stays within the person's gesture.
function activateOnKey(e: React.KeyboardEvent<HTMLElement>) {
  if (e.key !== 'Enter' && e.key !== ' ') return;
  e.preventDefault();
  e.currentTarget.click();
}

type View = { kind: 'ask' } | { kind: 'opened' } | { kind: 'failed'; sentence: string };

export interface FirstInstallDialogProps {
  /** Records the choice; a rejection shows the failure view. */
  onDecide: (d: InstallReportDecision) => Promise<unknown>;
  onClose: () => void;
}

export function FirstInstallDialog({ onDecide, onClose }: FirstInstallDialogProps) {
  const [source, setSource] = useState<InstallReportSource | ''>('');
  const [view, setView] = useState<View>({ kind: 'ask' });
  // Set on the first decision, synchronously, so a second click or key in
  // the same instant decides nothing and opens nothing.
  const decidedRef = useRef(false);
  const closedRef = useRef(false);
  const closeRef = useRef<HTMLButtonElement | null>(null);

  const close = useCallback(() => {
    if (closedRef.current) return;
    closedRef.current = true;
    onClose();
  }, [onClose]);

  const skip = useCallback(() => {
    if (decidedRef.current) return;
    decidedRef.current = true;
    onDecide({ choice: 'skip' }).then(close, (e: unknown) =>
      setView({ kind: 'failed', sentence: errorSentence(e, SAVE_FAILED) }),
    );
  }, [onDecide, close]);

  // Escape: a decline while asking, a close afterwards. Read through a ref
  // so useModalChrome's effect, which moves focus, runs once.
  const escapeRef = useRef<() => void>(skip);
  useEffect(() => {
    escapeRef.current = view.kind === 'ask' ? skip : close;
  }, [view.kind, skip, close]);
  const onEscape = useCallback(() => escapeRef.current(), []);
  const { initialFocusRef } = useModalChrome({ open: true, onClose: onEscape });

  useEffect(() => {
    if (view.kind !== 'ask') closeRef.current?.focus();
  }, [view.kind]);

  const report = (e: React.MouseEvent<HTMLAnchorElement>) => {
    if (decidedRef.current) {
      e.preventDefault();
      return;
    }
    decidedRef.current = true;
    // The link's own navigation opens the page. The view changes only once
    // the choice is saved, so the link is still in the page while the
    // browser follows it.
    onDecide({ choice: 'report', ...(source ? { source } : {}) }).then(
      () => setView({ kind: 'opened' }),
      (err: unknown) => setView({ kind: 'failed', sentence: errorSentence(err, SAVE_FAILED) }),
    );
  };

  return (
    <ModalPortal>
      {/* aria-hidden: the scrim is a click target, not content. */}
      <div
        data-scrim
        onClick={view.kind === 'ask' ? skip : close}
        aria-hidden
        style={{ position: 'fixed', inset: 0, background: 'rgba(0,0,0,0.6)', zIndex: 1000 }}
      />
      <div
        role="dialog"
        data-first-install
        aria-modal="true"
        aria-label={view.kind === 'ask' ? TITLE : 'Rasputin'}
        style={{
          position: 'fixed',
          inset: 0,
          margin: 'auto',
          height: 'fit-content',
          zIndex: 1001,
          background: 'var(--rasp-panel)',
          border: '1px solid rgba(var(--rasp-fg-rgb),0.18)',
          padding: '24px',
          width: 400,
          display: 'flex',
          flexDirection: 'column',
          gap: 16,
        }}
      >
        {view.kind === 'ask' ? (
          <>
            <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8 }}>
              <h2 style={{ color: 'var(--rasp-fg)', fontSize: 12, fontFamily: MONO, margin: 0 }}>{TITLE}</h2>
              <button
                type="button"
                data-close
                onClick={skip}
                aria-label="Close"
                style={{ background: 'none', border: 'none', cursor: 'pointer', padding: 0 }}
              >
                <X size={14} color="var(--rasp-dim)" />
              </button>
            </div>
            <p style={TEXT_STYLE}>{BODY}</p>
            <label style={{ ...TEXT_STYLE, display: 'flex', flexDirection: 'column', gap: 6 }}>
              Where did you first hear about Rasputin? (optional)
              <select
                ref={initialFocusRef as React.RefObject<HTMLSelectElement | null>}
                value={source}
                onChange={(e) => setSource(e.target.value as InstallReportSource | '')}
                style={{ fontFamily: MONO, fontSize: 11, padding: '4px 6px' }}
              >
                <option value="">No answer</option>
                {INSTALL_REPORT_SOURCES.map((s) => (
                  <option key={s.value} value={s.value}>
                    {s.label}
                  </option>
                ))}
              </select>
            </label>
            <div style={{ display: 'flex', gap: 8, justifyContent: 'flex-end' }}>
              <a
                href={installReportURL(source)}
                target="_blank"
                rel="noopener noreferrer"
                role="button"
                className={ACTION_CLASS}
                style={ACTION_STYLE}
                onClick={report}
                onKeyDown={activateOnKey}
              >
                Report this install
              </a>
              <button type="button" className={ACTION_CLASS} style={ACTION_STYLE} onClick={skip} onKeyDown={activateOnKey}>
                Skip
              </button>
            </div>
          </>
        ) : (
          <>
            <p role="status" style={TEXT_STYLE}>
              {view.kind === 'opened' ? OPENED : view.sentence}
            </p>
            <div style={{ display: 'flex', justifyContent: 'flex-end' }}>
              <button ref={closeRef} type="button" className={ACTION_CLASS} style={ACTION_STYLE} onClick={close}>
                CLOSE
              </button>
            </div>
          </>
        )}
      </div>
    </ModalPortal>
  );
}
