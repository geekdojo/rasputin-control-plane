// TC-988-01: template safety (CVE-2026-107889), the template accessibility
// duties, and the template-variables list (geekdojo/geekdojo-brain#988).
import assert from 'node:assert/strict';
import path from 'node:path';
import { test } from 'node:test';
import { templateProblems, type TemplateVariables } from './checks';
import { FIXTURES, read, readJSON, SRC, templates, THEME } from './theme-files';

const vars = readJSON<TemplateVariables>(path.join(THEME, 'template-variables.json'));

test('TC-988-01: every template the theme ships passes', () => {
  const problems = [...templates(SRC)].flatMap(([name, src]) => templateProblems(name, src, vars));
  assert.deepEqual(problems, []);
});

test('TC-988-01: the frame announces its message block', () => {
  const frame = read(path.join(SRC, 'template.ftl'));
  assert.match(frame, /<div id="kc-feedback" role="alert"[^>]*>/);
  assert.match(frame, /kc-feedback-text/);
});

for (const [fixture, rule] of [
  ['no-esc.ftl', /no-esc\.ftl:1: \?no_esc/],
  ['display-name-html.ftl', /display-name-html\.ftl:1: displayNameHtml/],
  ['unlisted-root.ftl', /unlisted-root\.ftl: reads the root somethingNobodyListed/],
  ['positive-tabindex.ftl', /positive-tabindex\.ftl:1: a positive tabindex/],
  ['inline-script.ftl', /inline-script\.ftl:1: an inline <script>/],
  ['inline-handler.ftl', /inline-handler\.ftl:1: an on\* handler/],
  ['javascript-url.ftl', /javascript-url\.ftl:1: a javascript: URL/],
  ['no-alert-role.ftl', /no-alert-role\.ftl: the frame's message block must carry role="alert"/],
] as const) {
  test(`TC-988-01: the fixture ${fixture} fails, naming the file, rule and line`, () => {
    const problems = templateProblems(fixture, read(path.join(FIXTURES, 'templates', fixture)), vars);
    assert.ok(problems.some((p) => rule.test(p)), `problems: ${JSON.stringify(problems)}`);
  });
}

// Keycloak injects an inline history script in front of the head end tag of a
// page it answers a POST with (BrowserHistoryHelper); the frame writes none,
// so it injects nothing (found by the CI walk, TC-988-18).
test('TC-988-01: the frame writes no head end tag, so Keycloak injects no inline script', () => {
  const frame = read(path.join(SRC, 'template.ftl')).replace(/<#--[\s\S]*?-->/g, '');
  assert.doesNotMatch(frame, /<\/head\s*>/i);
  assert.match(frame, /<body /);
});

// TC-988-46 (F-988-42): the chooser override reads our heading, keeps the
// form and button contract the flows and the rigs post, and passes the
// template rules.
test('TC-988-46: select-authenticator.ftl keeps the form contract and reads our heading', () => {
  const src = read(path.join(SRC, 'select-authenticator.ftl'));
  assert.deepEqual(templateProblems('select-authenticator.ftl', src, vars), []);
  const s = src.replace(/<#--[\s\S]*?-->/g, '');
  assert.match(s, /<#if section = "header">\s*\$\{msg\("rasputinChooseSecondStep"\)\}\s*<\/#if>/);
  assert.doesNotMatch(s, /loginChooseAuthenticator/);
  assert.match(s, /<form id="kc-select-credential-form"[^>]*action="\$\{url\.loginAction\}" method="post">/);
  const buttons = [...s.matchAll(/<button\b[^>]*>/g)].map((m) => m[0]);
  assert.equal(buttons.length, 1);
  assert.ok(buttons[0].includes('type="submit" name="authenticationExecution" value="${authenticationSelection.authExecId}"'), buttons[0]);
  for (const hook of ['kcButtonClass', 'kcButtonDefaultClass', 'kcButtonBlockClass', 'kcSelectAuthListItemClass']) {
    assert.ok(buttons[0].includes(`\${properties.${hook}!}`), `the option button has no ${hook}`);
  }
});

// TC-219-12 (geekdojo/geekdojo-brain#219): the add-passkey page says a passkey
// is an add-on, inside the passkey block and above the NAME label.
test('TC-219-12: webauthn-register.ftl reads rasputinPasskeyAddOn inside #rasputin-passkey, before NAME', () => {
  const s = read(path.join(SRC, 'webauthn-register.ftl')).replace(/<#--[\s\S]*?-->/g, '');
  const block = s.indexOf('<div id="rasputin-passkey"');
  const addOn = s.indexOf('${msg("rasputinPasskeyAddOn")}');
  const name = s.indexOf('${msg("rasputinPasskeyName")}');
  assert.ok(block >= 0 && addOn >= 0 && name >= 0, `block ${block}, add-on ${addOn}, name ${name}`);
  assert.ok(block < addOn && addOn < name, 'the add-on sentence sits inside the passkey block, before NAME');
  assert.equal(s.indexOf('${msg("rasputinPasskeyAddOn")}', addOn + 1), -1, 'read once');
});

test('TC-988-46: template-variables.json lists the chooser fields, and dropping one fails', () => {
  for (const f of ['authenticationSelections', 'authenticationSelections.authExecId', 'authenticationSelections.displayName',
    'authenticationSelections.helpText', 'authenticationSelections.iconCssClass']) {
    assert.ok(vars.roots.auth.includes(f), `auth.${f} is not listed`);
  }
  const without: TemplateVariables = { roots: { ...vars.roots, auth: vars.roots.auth.filter((f) => f !== 'authenticationSelections') } };
  assert.deepEqual(templateProblems('select-authenticator.ftl', read(path.join(SRC, 'select-authenticator.ftl')), without), [
    'select-authenticator.ftl: reads auth.authenticationSelections, which template-variables.json does not list',
  ]);
});
