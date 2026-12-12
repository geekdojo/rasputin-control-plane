// The trust page's Chrome/Chromium certificate command (geekdojo/geekdojo-brain#219).
// It lives here, not in the page, so the page and the functional test that runs
// it in a real Chromium (test/functional/chromium-ca-policy.functional.ts,
// TC-219-14) use the same string: a Next page file may export only its default.

/**
 * The command that makes Chrome and Chromium on Linux trust the cluster's
 * certificate. They don't trust a certificate from the system command alone, so
 * this writes their CACertificates enterprise policy into the managed-policy
 * folders of Chromium and Google Chrome. The managed folder merges every *.json
 * in it, so this replaces no existing policy. Only base64 characters from the
 * downloaded certificate reach the JSON string, so nothing else in the file can
 * end up in the policy. No loop and no $(…), so it works in any POSIX shell and
 * in fish.
 */
export function chromiumPolicyCommand(caURL: string): string {
  return (
    `curl -fsS ${caURL} -o rasputin-mesh-ca.pem` +
    ` && sed '/-----/d' rasputin-mesh-ca.pem | tr -cd 'A-Za-z0-9+/=' | sed 's/.*/{"CACertificates":["&"]}/' > rasputin-chromium-policy.json` +
    ` && sudo install -Dm644 rasputin-chromium-policy.json /etc/chromium/policies/managed/rasputin-mesh-ca.json` +
    ` && sudo install -Dm644 rasputin-chromium-policy.json /etc/opt/chrome/policies/managed/rasputin-mesh-ca.json`
  );
}
