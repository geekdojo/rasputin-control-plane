// TC-988-04: component styles generated from the kit, and sign-in sizing;
// F-988-12: no hard-coded colour in the theme's CSS
// (geekdojo/geekdojo-brain#988, ui.md §4.2).
import assert from 'node:assert/strict';
import path from 'node:path';
import { test } from 'node:test';
import { BTN_COLORS } from '../../components/kit';
import { COMPONENTS_CSS, generate } from '../styles';
import { hardCodedColours } from './colours';
import { read, SRC, templates, UI } from './theme-files';

const committed = () => read(path.join(UI, COMPONENTS_CSS));

test('TC-988-04: components.css is what the kit generates', () => {
  assert.equal(generate(), committed(), 'components.css is stale: run npm run identity-theme:styles');
});

test("TC-988-04: :hover rules carry the kit's BTN_COLORS hover values", () => {
  const css = committed();
  for (const v of ['primary', 'danger', 'ghost'] as const) {
    assert.ok(css.includes(`.rasp-btn-${v}:hover:not(:disabled) {\n  background: ${BTN_COLORS[v].hover};`), v);
  }
});

test('TC-988-04: changing one kit constant fails until the file is regenerated', () => {
  const was = BTN_COLORS.primary.hover;
  BTN_COLORS.primary.hover = 'rgba(var(--rasp-accent-rgb), 0.5)';
  try {
    const now = generate().split('\n');
    const old = committed().split('\n');
    const changed = now.filter((l, i) => l !== old[i]);
    assert.deepEqual(changed, ['  background: rgba(var(--rasp-accent-rgb), 0.5);']);
  } finally {
    BTN_COLORS.primary.hover = was;
  }
});

test('TC-988-04: signin.css sets inputs and buttons to at least 16 px', () => {
  const css = read(path.join(SRC, 'resources', 'css', 'signin.css')).replace(/\/\*[\s\S]*?\*\//g, '');
  const m = /([^{}]+)\{\s*font-size:\s*(\d+)px;\s*\}/g;
  const rules = [...css.matchAll(m)].map((r) => ({ selectors: r[1].split(',').map((s) => s.trim()), px: Number(r[2]) }));
  const sizing = rules.find((r) => r.selectors.includes('.rasp-signin input') && r.selectors.includes('.rasp-signin button'));
  assert.ok(sizing, 'no rule sizes .rasp-signin input and button');
  assert.ok(sizing.px >= 16, `inputs and buttons are ${sizing.px} px`);
  for (const s of ['.rasp-field', '.rasp-btn', '.rasp-signin select', '.rasp-signin textarea']) assert.ok(sizing.selectors.includes(s), s);
});

// F-988-12.
test('F-988-12: signin.css and components.css hold no hard-coded colour', () => {
  const problems = [
    ...hardCodedColours('signin.css', read(path.join(SRC, 'resources', 'css', 'signin.css'))),
    ...hardCodedColours('components.css', committed()),
  ];
  assert.deepEqual(problems, []);
});

test('F-988-12: the colour check catches a hex, a literal rgba and a named colour', () => {
  const css = '.a {\n  color: #fa3c04;\n}\n.b {\n  background: rgba(250, 60, 4, 0.1);\n}\n.c {\n  border: 1px solid white;\n}\n.d {\n  color: var(--rasp-fg);\n  background: rgba(var(--rasp-fg-rgb), 0.1);\n}\n';
  assert.deepEqual(hardCodedColours('fixture.css', css), [
    'fixture.css:2: the hex colour #fa3c04',
    'fixture.css:5: rgba() with a literal channel (250)',
    'fixture.css:8: the named colour white in border',
  ]);
});

test("F-988-12: no template or script sets or reads data-theme or the console's theme key", () => {
  const theme = read(path.join(UI, 'lib', 'theme.tsx'));
  const storageKey = /export const STORAGE_KEY = '([^']+)'/.exec(theme)?.[1];
  assert.ok(storageKey, 'lib/theme.tsx names no STORAGE_KEY');
  const files = [...templates(SRC).entries()];
  for (const f of ['rasputin-page.js', 'rasputin-passkeys.js', 'rasputin-webauthn.js', 'rasputin-webauthn-authenticate.js',
    'rasputin-recovery-codes.js', 'rasputin-frontchannel-logout.js', 'rasputin-autosubmit.js', 'webauthnRegister.js', 'webauthnAuthenticate.js', 'passkeysConditionalAuth.js']) {
    files.push([f, read(path.join(SRC, 'resources', 'js', f))]);
  }
  for (const [name, src] of files) {
    assert.doesNotMatch(src, /data-theme|dataset\.theme/, `${name} touches data-theme`);
    assert.ok(!src.includes(storageKey), `${name} names the console's theme key ${storageKey}`);
    assert.doesNotMatch(src, /localStorage/, `${name} reads browser storage`);
  }
});

// TC-988-48 (F-988-42, F-988-43, F-988-44): the "Try another way" chooser's
// option rules are scoped to its form, and the bare .rasp-choice-* rules the
// passkey step's key list, the conditional passkey page and login-otp's app
// list share are unchanged.
const CHOOSER = '#kc-select-credential-form';

/** Each rule's selectors and declarations, comments out (an @media's inner rules included). */
function rules(css: string): { selectors: string[]; decls: [string, string][] }[] {
  const text = css.replace(/\/\*[\s\S]*?\*\//g, '');
  return [...text.matchAll(/([^{}]+)\{([^{}]*)\}/g)].map((m) => ({
    selectors: m[1].split(',').map((s) => s.trim()),
    decls: m[2]
      .split(';')
      .map((d) => d.trim())
      .filter(Boolean)
      .map((d) => {
        const i = d.indexOf(':');
        return [d.slice(0, i).trim(), d.slice(i + 1).trim()] as [string, string];
      }),
  }));
}

// The bare rules as they stood before the chooser fix, declaration for
// declaration.
const BARE: Record<string, [string, string][]> = {
  '.rasp-choices': [['list-style', 'none'], ['margin', '0'], ['padding', '0']],
  '.rasp-choice-item': [
    ['display', 'flex'],
    ['align-items', 'center'],
    ['gap', '10px'],
    ['padding', '8px 0'],
    ['border-bottom', '1px solid rgba(var(--rasp-fg-rgb), 0.1)'],
  ],
  '.rasp-choice-body': [['display', 'flex'], ['flex-direction', 'column']],
  '.rasp-choice-heading': [['color', 'var(--rasp-fg)']],
};

/** The problems with the chooser's styles in a signin.css. */
function chooserStyleProblems(css: string): string[] {
  const out: string[] = [];
  const all = rules(css);
  for (const [sel, want] of Object.entries(BARE)) {
    const got = all.filter((r) => r.selectors.includes(sel)).flatMap((r) => r.decls);
    if (JSON.stringify(got) !== JSON.stringify(want)) out.push(`the bare ${sel} rules are ${JSON.stringify(got)}, want ${JSON.stringify(want)}`);
  }
  const choiceClass = /\.rasp-choice(s|-[a-z]+)\b/;
  for (const r of all) {
    for (const s of r.selectors) {
      if (choiceClass.test(s) && !(s in BARE) && !s.startsWith(CHOOSER + ' ')) out.push(`the selector ${s} styles a shared choice class outside ${CHOOSER}`);
    }
  }
  const option = all.filter((r) => r.selectors.includes(`${CHOOSER} .rasp-choice-item`)).flatMap((r) => r.decls);
  const get = (p: string) => option.find(([k]) => k === p)?.[1];
  if (get('white-space') !== 'normal') out.push(`the chooser's option sets white-space ${get('white-space')}, want normal`);
  const body = all.filter((r) => r.selectors.includes(`${CHOOSER} .rasp-choice-body`)).flatMap((r) => r.decls);
  if (!body.some(([k, v]) => k === 'min-width' && v === '0')) out.push("the chooser's option body does not set min-width: 0");
  return out;
}

test('TC-988-48: the chooser rules are scoped to its form and the shared rules are unchanged', () => {
  assert.deepEqual(chooserStyleProblems(read(path.join(SRC, 'resources', 'css', 'signin.css'))), []);
});

test("TC-988-48: the chooser option's bottom border is the kit's default button border", () => {
  const kit = rules(committed()).find((r) => r.selectors.includes('.rasp-btn-default'))?.decls.find(([k]) => k === 'border')?.[1];
  const ours = rules(read(path.join(SRC, 'resources', 'css', 'signin.css')))
    .filter((r) => r.selectors.includes(`${CHOOSER} .rasp-choice-item`))
    .flatMap((r) => r.decls)
    .find(([k]) => k === 'border-bottom')?.[1];
  assert.ok(kit, 'components.css has no .rasp-btn-default border');
  assert.equal(ours, kit);
});

test('TC-988-48: a signin.css with an option declaration moved onto the bare .rasp-choice-item fails', () => {
  const css = read(path.join(SRC, 'resources', 'css', 'signin.css'));
  const moved = css.replace(`${CHOOSER} .rasp-choice-item {`, '.rasp-choice-item {');
  assert.notEqual(moved, css);
  const problems = chooserStyleProblems(moved);
  assert.ok(problems.some((p) => p.startsWith('the bare .rasp-choice-item rules are')), JSON.stringify(problems));
  assert.ok(problems.some((p) => p.startsWith("the chooser's option sets white-space undefined")), JSON.stringify(problems));
});

test('TC-988-48: an unscoped chooser selector fails, naming it', () => {
  const css = read(path.join(SRC, 'resources', 'css', 'signin.css')) + '\nform .rasp-choice-arrow {\n  flex: none;\n}\n';
  assert.deepEqual(chooserStyleProblems(css), [`the selector form .rasp-choice-arrow styles a shared choice class outside ${CHOOSER}`]);
});
