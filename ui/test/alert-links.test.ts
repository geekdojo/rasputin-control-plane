import assert from 'node:assert/strict';
import { readdirSync, readFileSync, statSync } from 'node:fs';
import path from 'node:path';
import { describe, test } from 'node:test';
import { drillthroughPath } from '../lib/alert-links';
import type { Alert } from '../lib/types';
import { UI_ROOT } from './forbidden-list';

// TC-330-15 (geekdojo/geekdojo-brain#330): where an alert links to.

const alert = (over: Partial<Alert>): Alert => ({
  id: 'a1',
  severity: 'warn',
  source: 'security',
  title: 't',
  since: '2026-12-13T00:00:00Z',
  ...over,
});

describe('TC-330-15 alert drill-through', () => {
  test('an account alert opens the person on the Accounts page', () => {
    assert.equal(drillthroughPath(alert({ relatedKind: 'accounts', relatedId: 'a b/c' })), '/settings/accounts?id=a%20b%2Fc');
  });

  test('an accounts alert with no id links nowhere', () => {
    assert.equal(drillthroughPath(alert({ relatedKind: 'accounts' })), null);
  });

  test('node, job, app and setup are unchanged', () => {
    assert.equal(drillthroughPath(alert({ source: 'node', relatedKind: 'node', relatedId: 'n1' })), '/?select=n1');
    assert.equal(drillthroughPath(alert({ source: 'job', relatedKind: 'job', relatedId: 'j1' })), '/tasks?id=j1');
    assert.equal(drillthroughPath(alert({ source: 'app', relatedKind: 'app', relatedId: 'x' })), '/apps?id=x');
    assert.equal(drillthroughPath(alert({ source: 'setup' })), '/setup');
  });

  test('the helper has one definition, which the Alerts page imports', () => {
    const files: string[] = [];
    const walk = (dir: string) => {
      for (const name of readdirSync(dir)) {
        if (['node_modules', '.next', '.test-out', 'out', 'test'].includes(name)) continue;
        const p = path.join(dir, name);
        if (statSync(p).isDirectory()) walk(p);
        else if (/\.tsx?$/.test(name)) files.push(p);
      }
    };
    walk(UI_ROOT);
    const defining = files.filter((f) => /function drillthroughPath\b/.test(readFileSync(f, 'utf8')));
    assert.deepEqual(
      defining.map((f) => path.relative(UI_ROOT, f)),
      [path.join('lib', 'alert-links.ts')],
    );
    const page = readFileSync(path.join(UI_ROOT, 'app', '(authed)', 'alerts', 'page.tsx'), 'utf8');
    assert.match(page, /import \{ drillthroughPath \} from '\.\.\/\.\.\/\.\.\/lib\/alert-links';/);
  });
});
