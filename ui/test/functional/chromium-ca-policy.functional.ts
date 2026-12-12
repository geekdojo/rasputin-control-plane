// TC-219-14 (geekdojo/geekdojo-brain#219, F-219-01, F-219-07): the trust page's
// Chrome/Chromium command really makes Debian's packaged Chromium trust a
// certificate authority it did not trust before.
//
// What it proves: the exact string the page shows (chromiumPolicyCommand, the
// builder the page uses), run byte for byte with sh as root, sudo included,
// turns a certificate error in Debian's distribution Chromium into a clean load.
// What it does not prove: the Google Chrome folder (/etc/opt/chrome), Chromium
// as a snap or Flatpak, or Fedora's Chromium package. See
// docs/testing-chromium-ca-policy.md.
//
// How it runs: a --rm, uniquely named debian:stable-slim container, pinned by
// digest, with ca.test and site.test mapped to 127.0.0.1. chromium-ca-policy/
// inside.sh installs Chromium (unpinned, its version printed), makes a test CA
// and a site.test leaf, serves both, checks the servers with curl, then loads
// the page before and after the command. This file parses the evidence.
//
// Run it with Docker running: `cd ui && npm ci && npm run test:chromium-ca`.
// With no Docker it skips, unless RASPUTIN_CHROMIUM_FUNCTIONAL=required, which
// CI's frontend job sets: then the skip is a failure.
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { test } from 'node:test';
import { setTimeout as sleep } from 'node:timers/promises';
import { chromiumPolicyCommand } from '../../lib/trust-commands';

// debian:stable-slim's multi-platform index, resolved 2026-12-12. Bump by
// resolving the tag again (docker buildx imagetools inspect debian:stable-slim).
const IMAGE = 'debian:stable-slim@sha256:a64d9dbf633e2a2503afac76be521dc25d9b5765150b30d31a3914d4ae969cab';
const DOCKER = process.env.RASPUTIN_DOCKER_BIN || 'docker';
const REQUIRED = process.env.RASPUTIN_CHROMIUM_FUNCTIONAL === 'required';
// __dirname is .test-out/test/functional at run time, so ui/ is three up.
const UI = path.join(__dirname, '..', '..', '..');
const INSIDE = path.join(UI, 'test', 'functional', 'chromium-ca-policy', 'inside.sh');
// ERR_CERT_AUTHORITY_INVALID; certificate errors are -200 to -299 (net_error_list.h).
const ERR_CERT_AUTHORITY_INVALID = -202;
const isCertError = (e: number) => e <= -200 && e >= -299;

interface NetLogEvent {
  type?: number;
  params?: { net_error?: number };
}

/**
 * The net_error values the net log's events carry. It reads the parsed events
 * array, never the file's text: the constants table names every error there is.
 * A browser that exits before closing the log leaves the trailing "]}" off,
 * which Chromium's own log viewer also tolerates.
 */
function netErrors(file: string): number[] {
  const raw = readFileSync(file, 'utf8').trim();
  let log: { events?: NetLogEvent[] };
  try {
    log = JSON.parse(raw);
  } catch {
    log = JSON.parse(raw.replace(/,\s*$/, '') + ']}');
  }
  assert.ok(Array.isArray(log.events), `${file} has no events array`);
  return log.events.map((e) => e.params?.net_error).filter((n): n is number => typeof n === 'number');
}

function tail(s: string, lines = 40): string {
  return s.trimEnd().split('\n').slice(-lines).join('\n');
}

test('TC-219-14: the trust page command makes Debian\'s Chromium trust the certificate', { timeout: 30 * 60_000 }, async (t) => {
  if (spawnSync(DOCKER, ['info'], { stdio: 'ignore' }).status !== 0) {
    const why = `no Docker answering at "${DOCKER}"`;
    if (REQUIRED) assert.fail(`RASPUTIN_CHROMIUM_FUNCTIONAL=required, and ${why}`);
    t.skip(why);
    return;
  }

  // Step: pull, three tries, so one registry hiccup does not read as a failure.
  let pull = spawnSync(DOCKER, ['pull', '-q', IMAGE], { encoding: 'utf8' });
  for (let attempt = 2; attempt <= 3 && pull.status !== 0; attempt++) {
    t.diagnostic(`docker pull failed (attempt ${attempt - 1} of 3)`);
    await sleep(10_000);
    pull = spawnSync(DOCKER, ['pull', '-q', IMAGE], { encoding: 'utf8' });
  }
  assert.equal(pull.status, 0, `step pull: exit ${pull.status} after 3 tries\n${tail(`${pull.stdout}${pull.stderr}`)}`);

  // Under ui/ rather than the system temp dir: Docker on a Mac shares the home
  // folder with its VM, not /var/folders.
  const dir = mkdtempSync(path.join(UI, '.test-out', 'chromium-ca-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const out = path.join(dir, 'out');
  const commandFile = path.join(dir, 'command.sh');
  const command = chromiumPolicyCommand('http://ca.test/mesh-ca.pem');
  writeFileSync(commandFile, command + '\n');
  mkdirSync(out, { mode: 0o777 });
  const token = `rasputin-219-${randomUUID()}`;

  const name = `rasputin-chromium-ca-${randomUUID()}`;
  const started = Date.now();
  const run = spawnSync(
    DOCKER,
    [
      'run', '--rm', '--name', name,
      '--add-host', 'ca.test:127.0.0.1', '--add-host', 'site.test:127.0.0.1',
      '-v', `${INSIDE}:/harness/inside.sh:ro`,
      '-v', `${commandFile}:/harness/command.sh:ro`,
      '-v', `${out}:/out`,
      '-e', 'OUT=/out', '-e', `TOKEN=${token}`,
      IMAGE, 'sh', '/harness/inside.sh', '/harness/command.sh',
    ],
    // Bounds this one call; a hung container is removed by name below.
    { encoding: 'utf8', timeout: 25 * 60_000, maxBuffer: 64 * 1024 * 1024 },
  );
  if (run.error) spawnSync(DOCKER, ['rm', '-f', name], { stdio: 'ignore' });
  const output = `${run.stdout ?? ''}${run.stderr ?? ''}`;
  for (const line of output.trimEnd().split('\n')) t.diagnostic(line);
  t.diagnostic(`container ran for ${Math.round((Date.now() - started) / 1000)} s`);
  const failed = /^FAILED STEP (\S+)/m.exec(output)?.[1];
  const where = (step: string, code: number | null | string) => `step ${step}: exit ${code}\n${tail(output)}`;
  assert.equal(run.status, 0, where(failed ?? 'container', run.status ?? String(run.error)));

  // Before: a certificate authority error, and no page.
  const beforeDom = readFileSync(path.join(out, 'before.dom'), 'utf8');
  assert.ok(!beforeDom.includes(token), where('before', 'the page loaded before the command ran'));
  const before = netErrors(path.join(out, 'before.netlog.json'));
  assert.ok(before.includes(ERR_CERT_AUTHORITY_INVALID), where('before', `no net_error -202 event; net_errors: ${JSON.stringify(before)}`));
  t.diagnostic('before: an event carries net_error -202 (ERR_CERT_AUTHORITY_INVALID), and the DOM lacks the token');

  // Command: exit 0, the policy file in place.
  assert.equal(readFileSync(path.join(out, 'command.exit'), 'utf8').trim(), '0', where('command', 'non-zero'));
  t.diagnostic('command: exit 0');

  // After: the page, and no certificate error.
  const afterDom = readFileSync(path.join(out, 'after.dom'), 'utf8');
  const afterErrors = netErrors(path.join(out, 'after.netlog.json'));
  assert.deepEqual(afterErrors.filter(isCertError), [], where('after', 'a certificate net_error after the command'));
  assert.ok(afterDom.includes(token), where('after', `the DOM lacks the token; stderr:\n${tail(readFileSync(path.join(out, 'after.stderr'), 'utf8'))}`));
  t.diagnostic('after: the DOM holds the token, and no event carries a certificate net_error');
});
