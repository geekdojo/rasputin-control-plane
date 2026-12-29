'use client';

// /trust — unauthenticated first-run landing page, served over plain HTTP
// by the api's bootstrap listener (an operator browsing http://<cluster>.local
// is 302'd here). Walks the operator through installing this installation's
// certificate once per device, then hands off to the HTTPS login page where
// the passkey ceremony has the secure context it needs.
//
// Copy rules: vendor-neutral — "certificate", "secure connection", "passkey";
// no backend tech names in user-visible strings.

import { ArrowRight, Download, QrCode, ShieldCheck } from 'lucide-react';
import type { CSSProperties, ReactNode } from 'react';
import { useEffect, useState, useSyncExternalStore } from 'react';
import { CopyButton, DIM, FG, HAIR, Hint, PANEL, SectionLabel } from '../../components/kit';
import { ACCENT, accentA, MONO } from '../../components/ui-theme';
import { QrSvg } from '../../components/QrSvg';
import { isIPLiteral } from '../../lib/repair';
import { chromiumPolicyCommand } from '../../lib/trust-commands';

// Module-scope so their identities are stable — useSyncExternalStore resubscribes
// if the subscribe function changes.
const subscribeNever = () => () => {};
const getHostSnapshot = () => window.location.hostname || 'rasputin.local';
const getHostServerSnapshot = () => 'rasputin.local';
const getSearchSnapshot = () => window.location.search;
const getSearchServerSnapshot = () => '';

export default function TrustPage() {
  // Fallback for the static prerender; replaced with the real hostname
  // after hydration so commands and links work when the operator reaches
  // the box by IP or a custom hostname instead of rasputin.local.
  // window.location.hostname is an external, non-React value that never changes
  // for the life of the page. useSyncExternalStore reads it with an explicit
  // server snapshot, which is exactly the SSR-safe shape this needs — the old
  // version set it from an effect, which is a synchronous setState on effect
  // entry (react-hooks/set-state-in-effect).
  const host = useSyncExternalStore(subscribeNever, getHostSnapshot, getHostServerSnapshot);
  // An invite's QR opens /trust?next=signup (ui.md). Read the same way as the
  // host, and passed on only when it is exactly next=signup: an allow-list, so
  // nothing else in the query is ever echoed into a link (SEC-INPUT).
  const search = useSyncExternalStore(subscribeNever, getSearchSnapshot, getSearchServerSnapshot);
  const signup = search === '?next=signup';
  // The cluster's mDNS name, from the unauthenticated setup-state endpoint. It
  // feeds the REACH THIS SYSTEM block; best-effort, so it degrades to just the
  // reached host if the call fails.
  const [clusterHostname, setClusterHostname] = useState('');
  useEffect(() => {
    fetch('/api/setup/state')
      .then((r) => (r.ok ? r.json() : null))
      .then((s) => {
        if (!s) return;
        if (typeof s.clusterHostname === 'string') setClusterHostname(s.clusterHostname);
      })
      .catch(() => {});
  }, []);

  const caURL = `http://${host}/mesh-ca.pem`;
  // Sign-in works only on the cluster's name (the passkey's RP ID), so CONTINUE
  // SECURELY goes there when the name is known, and to /login rather than /,
  // because / drops the query on its way to /login.
  const secureHome = `https://${clusterHostname || host}/login${signup ? '?next=signup' : ''}`;
  const byAddress = isIPLiteral(host) && clusterHostname !== '';
  // "Reach this system" address. The QR encodes the cluster's .local name — the
  // identity that works end-to-end (CA install AND the later passkey, whose RP ID
  // is <cluster>.local). A same-segment phone resolves it over mDNS. Off-segment
  // it resolves only for a device that sends .local names to unicast DNS, which
  // Apple devices do not, and whose DNS server answers this one: the control
  // plane's nameserver (E3) or a Rasputin firewall. The old "reach it by IP"
  // fallback is retired. Falls back to the reached host when the cluster name
  // is not known, as on a dev box.
  const qrURL = `http://${clusterHostname || host}/`;

  const macCmd = `curl -fsS ${caURL} -o rasputin-mesh-ca.pem && sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain rasputin-mesh-ca.pem`;
  const debianCmd = `curl -fsS ${caURL} -o rasputin-mesh-ca.crt && sudo cp rasputin-mesh-ca.crt /usr/local/share/ca-certificates/ && sudo update-ca-certificates`;
  const fedoraCmd = `curl -fsS ${caURL} -o rasputin-mesh-ca.pem && sudo cp rasputin-mesh-ca.pem /etc/pki/ca-trust/source/anchors/ && sudo update-ca-trust`;
  // Firefox on Linux keeps its own certificate store and never reads the
  // system one, so the two commands above leave it warning. Self-contained on
  // purpose (re-downloads the certificate to a distribution-neutral path) so
  // it works on any distribution and doesn't depend on which command ran first.
  const chromiumCmd = chromiumPolicyCommand(caURL);
  const firefoxCmd = `curl -fsS ${caURL} -o rasputin-mesh-ca.pem && sudo install -Dm644 rasputin-mesh-ca.pem /usr/local/share/rasputin/mesh-ca.pem && sudo mkdir -p /etc/firefox/policies && printf '{"policies":{"Certificates":{"Install":["/usr/local/share/rasputin/mesh-ca.pem"]}}}\\n' | sudo tee /etc/firefox/policies/policies.json >/dev/null`;

  return (
    <div
      style={{
        minHeight: '100vh',
        background: 'var(--rasp-bg)',
        display: 'flex',
        alignItems: 'center',
        justifyContent: 'center',
        fontFamily: MONO,
        padding: 24,
      }}
    >
      <div
        style={{
          width: 640,
          maxWidth: '100%',
          background: PANEL,
          border: `1px solid ${HAIR}`,
          padding: '28px 26px',
          display: 'flex',
          flexDirection: 'column',
          gap: 18,
        }}
      >
        <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
          <ShieldCheck size={14} color={ACCENT} />
          <span style={{ color: FG, fontSize: 13, letterSpacing: '0.18em' }}>RASPUTIN</span>
          <span style={{ marginLeft: 'auto', color: DIM, fontSize: 9, letterSpacing: '0.12em' }}>FIRST-RUN TRUST</span>
        </div>

        <div>
          <h1 style={{ color: FG, fontSize: 14, letterSpacing: '0.14em', margin: 0, fontWeight: 500 }}>
            SECURE YOUR CONNECTION
          </h1>
          <p style={{ color: DIM, fontSize: 11, lineHeight: 1.7, margin: '10px 0 0' }}>
            This system created its own certificate when it first powered on. Install it once on each
            device you&apos;ll use — after that, every connection to this system is a real, fully encrypted
            secure connection, with no browser warnings.
          </p>
          {byAddress && (
            <p style={{ color: DIM, fontSize: 11, lineHeight: 1.7, margin: '10px 0 0' }}>
              You reached this system by its address. You can install the certificate here, but signing in
              needs https://{clusterHostname}.
            </p>
          )}
        </div>

        {/* Reach-this-system: the name + a QR to open on another device.
            The old IP fallback is retired: the QR carries the cluster's name
            whenever it is known. Off-segment that name resolves only for some
            devices (see qrURL above). The passkey RP ID stays <cluster>.local
            (ADR-0003); DNS only makes .local resolve
            wider, it never moves passkey off the name. */}
        <section
          style={{
            border: `1px solid ${HAIR}`,
            background: '#0b1220',
            padding: '14px 16px',
            display: 'flex',
            gap: 18,
            alignItems: 'center',
            flexWrap: 'wrap',
          }}
        >
          <div style={{ flex: 1, minWidth: 210, display: 'flex', flexDirection: 'column', gap: 8 }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
              <QrCode size={12} color={ACCENT} />
              <SectionLabel>REACH THIS SYSTEM</SectionLabel>
            </div>
            {clusterHostname ? (
              <AddrRow label="name" value={clusterHostname} />
            ) : (
              <AddrRow label="host" value={host} />
            )}
            <Hint>Scan the code to open this system on your phone.</Hint>
          </div>
          <div style={{ display: 'flex', flexDirection: 'column', alignItems: 'center', gap: 6 }}>
            <div style={{ padding: 6, background: '#fff', borderRadius: 6 }}>
              <QrSvg text={qrURL} size={128} />
            </div>
            <span style={{ color: DIM, fontSize: 9, letterSpacing: '0.1em' }}>SCAN TO OPEN</span>
          </div>
        </section>

        <section>
          <SectionLabel>IPHONE / IPAD</SectionLabel>
          <LinkBtn href="/api/mesh/ios-profile" download>
            <Download size={11} /> DOWNLOAD CONFIGURATION PROFILE
          </LinkBtn>
          <Hint style={{ marginTop: 8 }}>
            After downloading, install it via Settings → General → VPN &amp; Device Management, then
            enable full trust under Settings → General → About → Certificate Trust Settings.
          </Hint>
        </section>

        <section>
          <SectionLabel>MACOS</SectionLabel>
          <Hint style={{ marginBottom: 6 }}>Run in Terminal (asks for your password):</Hint>
          <CmdBlock value={macCmd} />
        </section>

        <section>
          <SectionLabel>LINUX</SectionLabel>
          <Hint style={{ marginBottom: 6 }}>Debian / Ubuntu:</Hint>
          <CmdBlock value={debianCmd} />
          <Hint style={{ margin: '10px 0 6px' }}>Fedora / RHEL:</Hint>
          <CmdBlock value={fedoraCmd} />
          {/* Chrome and Chromium on Linux don't take a new root from the
              system command alone; their CACertificates policy does, with
              nothing else installed (first-run-bootstrap.md, Pi OS bench).
              test/functional/chromium-ca-policy.functional.ts runs this exact
              command against Debian's Chromium (geekdojo/geekdojo-brain#219). */}
          <Hint style={{ margin: '10px 0 6px' }}>
            Then, if you use Chrome, or Chromium installed from your distribution&apos;s packages, run this as well:
          </Hint>
          <CmdBlock value={chromiumCmd} />
          <Hint style={{ marginTop: 6 }}>
            Chrome and Chromium on Linux don&apos;t trust a certificate from the system command alone, so they
            keep warning until you run this. Fully quit the browser and reopen it afterwards. Chromium installed
            as a snap or Flatpak keeps its own settings, and this command doesn&apos;t reach it.
          </Hint>
          <Hint style={{ margin: '10px 0 6px' }}>
            Then, if you use Firefox — on any distribution, in addition to the command above:
          </Hint>
          <CmdBlock value={firefoxCmd} />
          <Hint style={{ marginTop: 6 }}>
            Firefox keeps its own certificate store and never reads the system one, so it keeps
            warning until you run this. Fully quit Firefox and reopen it afterwards. If your
            machine already has an /etc/firefox/policies/policies.json, this replaces it — add the
            Certificates section to your existing file instead.
          </Hint>
        </section>

        <section>
          <SectionLabel>WINDOWS</SectionLabel>
          {/* .crt, not .pem: Windows has no shell association for .pem, so the
              download could not be opened at all and these steps dead-ended
              (found 2026-09-15). Same bytes either way — crypt32 reads base64
              inside a .crt — so this is the envelope, not a conversion. */}
          <LinkBtn href="/mesh-ca.crt" download>
            <Download size={11} /> DOWNLOAD CERTIFICATE
          </LinkBtn>
          <Hint style={{ marginTop: 8 }}>
            Right-click the downloaded file → Install Certificate… → Local Machine (this prompts for
            an administrator) → Place all certificates in the following store → Browse → Trusted Root
            Certification Authorities.
          </Hint>
          <Hint style={{ marginTop: 6 }}>
            Choose Local Machine, not Current User. Current User is the default and installs the
            certificate for your account only — other accounts, and services on that machine, keep
            warning.
          </Hint>
        </section>

        <div style={{ borderTop: `1px solid ${HAIR}`, paddingTop: 16, display: 'flex', flexDirection: 'column', gap: 10 }}>
          {/* Browsers that DO read the system store still only pick up new
              certificates at launch — found on the first Mu hardware bench,
              2026-06-12. Firefox on Linux is a different failure: it never
              reads the system store at all, so restarting alone can never fix
              it and the old copy of this hint sent operators in circles. The
              usual Debian workaround (point Firefox's root module at the system
              store by replacing libnssckbi.so with p11-kit-trust.so) is not
              available either — distribution Firefox builds such as Raspberry
              Pi OS 151.0.3-1+rpt1 ship no libnssckbi.so at all, the roots are
              compiled into libxul.so. The enterprise policy above is the one
              mechanism that works regardless of build layout, and it applies to
              profiles created later. Found on the Pi desktop bench, 2026-07-30. */}
          <Hint>
            Still seeing a warning after installing? Quit and reopen your browser — browsers only
            pick up new certificates when they start. On Linux, Chrome, Chromium and Firefox also
            need their own command above.
          </Hint>
          <LinkBtn href={secureHome} primary>
            CONTINUE SECURELY <ArrowRight size={12} />
          </LinkBtn>
          <Hint>
            Install the certificate first. A certificate warning on a sign-in page means it isn&apos;t your
            Rasputin, so don&apos;t sign in past one.
          </Hint>
        </div>
      </div>
    </div>
  );
}

// Anchor styled like the kit's Btn — the kit component renders a <button>,
// and these actions are real navigations/downloads, so they stay <a>.
function LinkBtn({
  href,
  primary = false,
  download = false,
  children,
}: {
  href: string;
  primary?: boolean;
  download?: boolean;
  children: ReactNode;
}) {
  const [hover, setHover] = useState(false);
  const style: CSSProperties = {
    display: 'inline-flex',
    alignItems: 'center',
    gap: 6,
    padding: primary ? '8px 14px' : '6px 12px',
    border: `1px solid ${primary ? accentA(0.35) : 'rgba(var(--rasp-fg-rgb),0.22)'}`,
    background: hover
      ? primary
        ? accentA(0.16)
        : 'rgba(var(--rasp-fg-rgb),0.1)'
      : primary
        ? accentA(0.08)
        : 'rgba(var(--rasp-fg-rgb),0.04)',
    color: primary ? ACCENT : FG,
    fontSize: 10,
    fontFamily: MONO,
    letterSpacing: '0.08em',
    textDecoration: 'none',
    cursor: 'pointer',
    transition: 'background 0.15s',
    whiteSpace: 'nowrap',
    alignSelf: 'flex-start',
  };
  return (
    <a
      href={href}
      style={style}
      onMouseEnter={() => setHover(true)}
      onMouseLeave={() => setHover(false)}
      {...(download ? { download: true } : {})}
    >
      {children}
    </a>
  );
}

// Command + COPY overlay — same idiom as the mesh keys page's CopyBlock:
// every copyable value ships with a CopyButton, never a bare code block.
function CmdBlock({ value }: { value: string }) {
  return (
    <div style={{ position: 'relative' }}>
      <pre
        style={{
          margin: 0,
          padding: '8px 64px 8px 10px',
          background: '#060c16',
          border: `1px solid ${HAIR}`,
          color: '#cdd6e4',
          fontSize: 10,
          fontFamily: MONO,
          whiteSpace: 'pre-wrap',
          wordBreak: 'break-all',
          lineHeight: 1.6,
        }}
      >
        {value}
      </pre>
      <div style={{ position: 'absolute', top: 4, right: 4 }}>
        <CopyButton value={value} />
      </div>
    </div>
  );
}

// AddrRow — a short labeled, copyable address line for the REACH THIS SYSTEM block.
function AddrRow({ label, value }: { label: string; value: string }) {
  return (
    <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
      <span
        style={{
          color: DIM,
          fontSize: 9,
          width: 28,
          letterSpacing: '0.1em',
          textTransform: 'uppercase',
          flexShrink: 0,
        }}
      >
        {label}
      </span>
      <code style={{ color: '#cdd6e4', fontSize: 12, fontFamily: MONO, wordBreak: 'break-all' }}>
        {value}
      </code>
      <div style={{ marginLeft: 'auto', flexShrink: 0 }}>
        <CopyButton value={value} />
      </div>
    </div>
  );
}
