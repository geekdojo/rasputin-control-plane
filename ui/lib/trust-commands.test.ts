// geekdojo/geekdojo-brain#219, F-219-10: the Chrome/Chromium command writes only
// base64 characters from the downloaded certificate into the policy JSON.
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import { chromiumPolicyCommand } from './trust-commands';

/**
 * Runs the command's text step (the part between the download and the sudo
 * installs) with sh on a given rasputin-mesh-ca.pem, and returns the policy file.
 * No network and no sudo: only the pipeline that builds the JSON runs.
 */
function policyFor(pem: string): string {
  const parts = chromiumPolicyCommand('http://home1.local/mesh-ca.pem').split(' && ');
  const pipeline = parts.find((p) => p.startsWith("sed '/-----/d' rasputin-mesh-ca.pem"));
  assert.ok(pipeline, 'the command has a step that turns rasputin-mesh-ca.pem into the policy');
  const dir = mkdtempSync(path.join(tmpdir(), 'trust-commands-'));
  try {
    writeFileSync(path.join(dir, 'rasputin-mesh-ca.pem'), pem);
    const run = spawnSync('sh', ['-c', pipeline], { cwd: dir, encoding: 'utf8' });
    assert.equal(run.status, 0, `sh exit ${run.status}: ${run.stderr}`);
    return readFileSync(path.join(dir, 'rasputin-chromium-policy.json'), 'utf8');
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

test('the Chromium policy holds the certificate body as one base64 string', () => {
  const pem = '-----BEGIN CERTIFICATE-----\r\nMIIBszCCAVmgAwIBAgIU\r\nAbC+/9==\r\n-----END CERTIFICATE-----\r\n';
  assert.deepEqual(JSON.parse(policyFor(pem)), { CACertificates: ['MIIBszCCAVmgAwIBAgIUAbC+/9=='] });
});

test('a certificate body holding ", , and } puts only base64 characters in the policy', () => {
  const pem =
    '-----BEGIN CERTIFICATE-----\n' +
    'MIIB"]},"ExtensionInstallForcelist":["evil;https://x.test/u"],"y":["\n' +
    '-----END CERTIFICATE-----\n';
  const policy = JSON.parse(policyFor(pem)) as Record<string, unknown>;
  assert.deepEqual(Object.keys(policy), ['CACertificates']);
  const certs = policy.CACertificates as unknown[];
  assert.equal(certs.length, 1);
  assert.match(String(certs[0]), /^[A-Za-z0-9+/=]*$/);
  assert.equal(certs[0], 'MIIBExtensionInstallForcelistevilhttps//xtest/uy');
});
