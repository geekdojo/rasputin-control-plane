// TC-988-09: build.mjs and the resource allowlist the door proxy reads
// (Identity 4.3, geekdojo/geekdojo-brain#985), including the bare-specifier
// refusal (F-988-02) (geekdojo/geekdojo-brain#988). TC-988-57 to TC-988-59:
// the content-addressed assets directory (F-988-53).
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { cpSync, existsSync, mkdtempSync, readdirSync, readFileSync, rmSync, unlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { after, test } from 'node:test';
import { sha256 } from './checks';
import { read, readJSON, THEME, UI } from './theme-files';

const scratch: string[] = [];
after(() => scratch.forEach((d) => rmSync(d, { recursive: true, force: true })));

function tmp(): string {
  const d = mkdtempSync(path.join(tmpdir(), 'identity-theme-'));
  scratch.push(d);
  return d;
}

/** A copy of ui/identity-theme and ui/styles in a fresh tree, to break. */
function copyTree(): string {
  const root = tmp();
  cpSync(THEME, path.join(root, 'ui', 'identity-theme'), { recursive: true, filter: (s) => !s.includes(`${path.sep}test`) });
  cpSync(path.join(UI, 'styles'), path.join(root, 'ui', 'styles'), { recursive: true });
  return path.join(root, 'ui');
}

function run(ui: string, ...args: string[]) {
  const r = spawnSync(process.execPath, [path.join(ui, 'identity-theme', 'build.mjs'), ...args], { encoding: 'utf8' });
  return { status: r.status, stderr: r.stderr.trim() };
}

interface Allow {
  keycloak: string;
  assets: string;
  login: string[];
  common: string[];
}

/** Builds the tree under ui into a fresh directory; the output and its allowlist. */
function built(ui: string): { out: string; allow: Allow } {
  const out = path.join(tmp(), 'theme');
  const r = run(ui, out);
  assert.equal(r.status, 0, r.stderr);
  return { out, allow: readJSON<Allow>(path.join(out, 'resource-allowlist.json')) };
}

/** Every file under dir, relative to it, with forward slashes. */
function files(dir: string): string[] {
  return readdirSync(dir, { recursive: true, withFileTypes: true })
    .filter((e) => e.isFile())
    .map((e) => path.relative(dir, path.join(e.parentPath, e.name)).split(path.sep).join('/'))
    .sort();
}

// Our files, as the build places them under login/resources/<H>/.
const OURS = ['css/tokens.css', 'css/signin.css', 'css/components.css', 'css/fonts/JetBrainsMono-Regular.woff2',
  'css/fonts/JetBrainsMono-Medium.woff2', 'css/fonts/JetBrainsMono-SemiBold.woff2', 'css/fonts/OFL.txt',
  'js/rasputin-page.js', 'js/webauthnRegister.js', 'js/webauthnAuthenticate.js', 'js/passkeysConditionalAuth.js', 'img/key.svg'];

test('TC-988-09: the build writes the tree, the tokens, the fonts and the allowlist', () => {
  const { out, allow } = built(UI);
  for (const f of ['login/theme.properties', 'login/template.ftl', 'login/messages/messages_en.properties']) {
    assert.ok(existsSync(path.join(out, f)), f);
  }
  const res = path.join(out, 'login/resources', allow.assets);
  for (const f of OURS) assert.ok(existsSync(path.join(res, f)), f);
  // tokens.css names its fonts by ./fonts/, which is where they are.
  const tokens = readFileSync(path.join(res, 'css/tokens.css'), 'utf8');
  for (const m of tokens.matchAll(/url\('\.\/fonts\/([^']+)'\)/g)) {
    assert.ok(existsSync(path.join(res, 'css/fonts', m[1])), m[1]);
  }
  assert.equal(allow.keycloak, '26.8.4');
  assert.deepEqual(allow.common, ['vendor/rfc4648/rfc4648.js']);
  for (const f of ['css/signin.css', 'css/tokens.css', 'js/rasputin-page.js', 'js/webauthnRegister.js', 'img/key.svg', 'js/passkeysConditionalAuth.js']) {
    assert.ok(allow.login.includes(`${allow.assets}/${f}`), f);
  }
  // parent-base resources a template or module references
  for (const f of ['js/passwordVisibility.js', 'js/menu-button-links.js']) assert.ok(allow.login.includes(f), f);
  assert.ok(!allow.login.includes('js/authChecker.js'), 'a base module nothing references is not allowed');
});

test('the sign-in mask and favicon ship the approved A2-R1 mark', () => {
  const { out, allow } = built(UI);
  const res = path.join(out, 'login/resources', allow.assets);
  // Pin the rasputin-site originals so the build stays independent of a sibling checkout.
  // The mask needs transparent padding. An opaque field would paint a solid square.
  const pins = [
    ['brand.svg', 'brand/rasputin-mark-transparent.svg', 'afe514471f9785c0e1bd6cd8c33f6b73c05d52ebe54ccfcf07b4d2326a789c86'],
    ['favicon.svg', 'favicon.svg', '75296862a462dc030a21e626cd2adb10f2fe470c95f4b9631cbcfc77deefe790'],
  ];
  for (const [name, source, digest] of pins) {
    const svg = read(path.join(res, 'img', name)).replace(/\r\n/g, '\n');
    assert.equal(sha256(svg), digest, `Restore ${name} from rasputin-site/static/${source}`);
  }
  assert.match(read(path.join(res, 'css/signin.css')), /\.rasp-icon-brand\s*\{[^}]*mask-image:\s*url\(['"]?\.\.\/img\/brand\.svg['"]?\)/);
  assert.match(read(path.join(out, 'login/template.ftl')), /<link rel="icon"[^>]*\/img\/favicon\.svg"/);
});

// TC-988-57: <H> is a pure function of every served file, and of nothing else.
test('TC-988-57: the assets directory changes with every served byte, and only with those', () => {
  const edits: [string, (ui: string) => void, boolean][] = [
    ['identical', () => {}, false],
    ['signin.css', (ui) => appendTo(path.join(ui, 'identity-theme/src/login/resources/css/signin.css'), ' '), true],
    ['tokens.css', (ui) => appendTo(path.join(ui, 'styles/tokens.css'), ' '), true],
    ['a woff2 font', (ui) => appendTo(path.join(ui, 'styles/fonts/JetBrainsMono-Regular.woff2'), '\0'), true],
    ['a template only', (ui) => appendTo(path.join(ui, 'identity-theme/src/login/error.ftl'), ' '), false],
  ];
  const base = built(copyTree()).allow.assets;
  assert.match(base, /^[0-9a-f]{16}$/);
  for (const [what, edit, changes] of edits) {
    const ui = copyTree();
    edit(ui);
    const h = built(ui).allow.assets;
    assert.match(h, /^[0-9a-f]{16}$/, what);
    if (changes) assert.notEqual(h, base, `${what}: a one-byte change keeps the assets directory`);
    else assert.equal(h, base, `${what}: the assets directory changed`);
  }
});

function appendTo(file: string, text: string) {
  writeFileSync(file, Buffer.concat([readFileSync(file), Buffer.from(text)]));
}

// TC-988-58: the output layout, theme.properties and the allowlist.
test('TC-988-58: our files live only under login/resources/<H>/, which theme.properties and the allowlist name', () => {
  const { out, allow } = built(UI);
  const H = allow.assets;
  assert.match(H, /^[0-9a-f]{16}$/);
  assert.deepEqual(readdirSync(path.join(out, 'login/resources')), [H]);
  const shipped = files(path.join(out, 'login/resources', H));
  for (const f of OURS) assert.ok(shipped.includes(f), f);
  const props = readFileSync(path.join(out, 'login/theme.properties'), 'utf8');
  assert.deepEqual([...props.matchAll(/^rasputinAssets=(.*)$/gm)].map((m) => m[1]), [H]);
  const ours = allow.login.filter((f) => f.startsWith(`${H}/`)).map((f) => f.slice(H.length + 1));
  assert.deepEqual(ours.sort(), shipped, 'every shipped file is allowlisted under <H>/, and nothing else is');
  const unprefixed = allow.login.filter((f) => !f.startsWith(`${H}/`));
  assert.deepEqual(unprefixed, ['js/menu-button-links.js', 'js/passwordVisibility.js']);
  for (const f of unprefixed) assert.ok(!shipped.includes(f), `${f} is one of ours, listed unprefixed`);
  assert.deepEqual(allow.common, ['vendor/rfc4648/rfc4648.js']);
});

test('TC-988-09: a wrong argument count exits 2 with a usage sentence', () => {
  for (const args of [[], ['a', 'b']]) {
    const r = run(UI, ...args);
    assert.equal(r.status, 2);
    assert.match(r.stderr, /^Usage: node build\.mjs <OUT>/);
  }
});

const refusals: [string, (ui: string) => void, RegExp][] = [
  ['a missing source', (ui) => unlinkSync(path.join(ui, 'identity-theme/src/login/theme.properties')), /theme source .*theme\.properties is missing/],
  ['a missing token file', (ui) => unlinkSync(path.join(ui, 'styles/tokens.css')), /token file .*tokens\.css is missing/],
  ['a missing font', (ui) => unlinkSync(path.join(ui, 'styles/fonts/JetBrainsMono-Medium.woff2')), /font .*JetBrainsMono-Medium\.woff2 that tokens\.css names is missing/],
  // TC-988-59 (F-988-56): the reference checks under the assets directory.
  ['a template naming a file of ours without the assets segment', (ui) => {
    const f = path.join(ui, 'identity-theme/src/login/error.ftl');
    writeFileSync(f, readFileSync(f, 'utf8') + '<script type="module" src="${url.resourcesPath}/js/rasputin-page.js"></script>\n');
  }, /^The template error\.ftl references the theme file js\/rasputin-page\.js without \$\{properties\.rasputinAssets\}\//],
  ['a prefixed template reference to no file', (ui) => {
    const f = path.join(ui, 'identity-theme/src/login/error.ftl');
    writeFileSync(f, readFileSync(f, 'utf8') + '<script type="module" src="${url.resourcesPath}/${properties.rasputinAssets}/js/nope.js"></script>\n');
  }, /^The template error\.ftl references \$\{properties\.rasputinAssets\}\/js\/nope\.js, which is not a theme file/],
  ['a prefixed template reference to a base file', (ui) => {
    const f = path.join(ui, 'identity-theme/src/login/error.ftl');
    writeFileSync(f, readFileSync(f, 'utf8') + '<script type="module" src="${url.resourcesPath}/${properties.rasputinAssets}/js/passwordVisibility.js"></script>\n');
  }, /^The template error\.ftl references \$\{properties\.rasputinAssets\}\/js\/passwordVisibility\.js, which is not a theme file/],
  ['a fork importing rfc4648 three levels up', (ui) => {
    const f = path.join(ui, 'identity-theme/src/login/resources/js/webauthnAuthenticate.js');
    writeFileSync(f, readFileSync(f, 'utf8').replace('"../../../../common/', '"../../../common/'));
  }, /^The module js\/webauthnAuthenticate\.js imports \.\.\/\.\.\/\.\.\/common\/keycloak\/vendor\/rfc4648\/rfc4648\.js, outside the theme's resources\./],
  ['a style sheet naming a missing image', (ui) => {
    const f = path.join(ui, 'identity-theme/src/login/resources/css/signin.css');
    writeFileSync(f, readFileSync(f, 'utf8') + ".x { background: url('../img/missing.svg'); }\n");
  }, /^The style sheet css\/signin\.css references \$\{properties\.rasputinAssets\}\/img\/missing\.svg, which is not a theme file/],
  ['a dangling template reference', (ui) => {
    const f = path.join(ui, 'identity-theme/src/login/error.ftl');
    writeFileSync(f, readFileSync(f, 'utf8') + '<script type="module" src="${url.resourcesPath}/js/nowhere.js"></script>\n');
  }, /The template error\.ftl references js\/nowhere\.js, which is neither a theme file nor a base file/],
  ['a bare import in our module', (ui) => {
    const f = path.join(ui, 'identity-theme/src/login/resources/js/rasputin-page.js');
    writeFileSync(f, 'import { base64url } from "rfc4648";\n' + readFileSync(f, 'utf8'));
  }, /The module js\/rasputin-page\.js imports the bare specifier "rfc4648"/],
  ['a referenced base module with a bare import', (ui) => {
    // Load base's own webauthnRegister.js, outside the assets directory, instead of our fork.
    const f = path.join(ui, 'identity-theme/src/login/resources/js/rasputin-webauthn.js');
    writeFileSync(f, readFileSync(f, 'utf8').replace("from './webauthnRegister.js'", "from '../../js/webauthnRegister.js'"));
  }, /The base module js\/webauthnRegister\.js, which the theme loads, imports the bare specifier "rfc4648"/],
];

for (const [what, breakIt, want] of refusals) {
  test(`TC-988-09/TC-988-59: ${what} exits 1 with one sentence naming the file, and writes nothing`, () => {
    const ui = copyTree();
    breakIt(ui);
    const out = path.join(tmp(), 'theme');
    const r = run(ui, out);
    assert.equal(r.status, 1, r.stderr);
    assert.match(r.stderr, want);
    assert.equal(r.stderr.split('\n').length, 1, r.stderr);
    assert.ok(!existsSync(out), 'a refused build wrote its output');
  });
}

test('TC-988-59: the real tree builds with exit 0', () => {
  assert.equal(run(copyTree(), path.join(tmp(), 'theme')).status, 0);
});
