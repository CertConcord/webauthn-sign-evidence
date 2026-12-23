import test from 'node:test';
import assert from 'node:assert/strict';
import {readdirSync, readFileSync} from 'node:fs';

const directory = new URL('./', import.meta.url);
const modules = readdirSync(directory)
  .filter(name => name.endsWith('.mjs') && !name.endsWith('.test.mjs'))
  .sort();
const producesJws = name =>
  /compactjws/i.test(name) || /^(?:prepare|complete|serialize|sign|create|build)\w*jws/i.test(name);

test('reference modules export no compact JWS construction entry point', async () => {
  assert.ok(modules.length > 0);
  for (const name of modules) {
    const exported = Object.keys(await import(new URL(name, directory)));
    assert.deepEqual(exported.filter(producesJws), [], name);
  }
});

test('reference modules import no signing or private-key primitive', () => {
  for (const name of modules) {
    const source = readFileSync(new URL(name, directory), 'utf8');
    for (const match of source.matchAll(/import\s*\{([^}]*)\}\s*from\s*'node:crypto'/g)) {
      const names = match[1].split(',').map(item => item.trim().split(/\s+as\s+/)[0]);
      for (const forbidden of ['sign', 'createSign', 'createPrivateKey',
        'generateKeyPair', 'generateKeyPairSync'])
        assert.ok(!names.includes(forbidden), `${name} imports ${forbidden}`);
    }
  }
});
