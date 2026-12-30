import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import test from 'node:test';
import {fileURLToPath} from 'node:url';
import {issue, root, signedAttribute} from '../tools/synthetic-timestamp.mjs';
import {checkFixedToken, checkPurpose, elements} from './fixed-timestamp-token.mjs';
import {readRsaResponse} from './rsa-timestamp-response.mjs';
import {present} from './superseded.mjs';

const read = name => readFileSync(new URL('../vectors/' + name, import.meta.url));
const vector = JSON.parse(read('timestamp-signed-attributes.json'));
const responses = JSON.parse(read('rsa-timestamp-response.json'));
const operation = read('operation-evidence.json');
const base64 = value => Buffer.from(value, 'base64');
const digest = value => createHash('sha256').update(value).digest('hex');
const errors = {'repeated-attribute': 'repeated attribute', 'attribute-values': 'attribute values',
  'algorithm-protection': 'algorithm protection', 'attribute-order': 'attribute order'};

const stored = responses.cases.find(({id}) => id === 'stored-response');
const response = base64(stored.responseDerBase64);
const request = base64(stored.requestDerBase64);
const covered = base64(responses.coveredBase64[stored.covered]);
const rsaRoot = base64(responses.rootsDerBase64.root);
const hex = text => Buffer.from(text, 'hex');

function der(tag, ...parts) {
  const content = Buffer.concat(parts);
  const size = content.length;
  const length = size < 128 ? [size] : size < 256 ? [0x81, size] : [0x82, size >> 8, size & 255];
  return Buffer.concat([Buffer.from([tag, ...length]), content]);
}

function withDerContent(bytes, [index, ...path], edit) {
  if (index === undefined) return edit(bytes);
  const nodes = elements(bytes);
  const {tag, content} = nodes[index];
  return Buffer.concat(nodes.map(({raw}, at) =>
    at === index ? der(tag, withDerContent(content, path, edit)) : raw));
}

const rsaSignedData = [0, 1, 1, 0];
const timestampingExtension = der(0x30, hex('0603551d250101ff040c300a06082b06010505070308'));
const malformedExtension = der(0x30, hex('0601800400'));
const addMalformedExtension = content => Buffer.concat([content, malformedExtension]);

function pythonResults(check, inputs) {
  const code = `
import base64
import json
import sys
from reader import Refused, close
from responses import response
from tokens import for_timestamping, token

check = {'token': token, 'response': response, 'purpose': for_timestamping}[sys.argv[1]]
for fields in json.load(sys.stdin):
    try:
        check(*(value if isinstance(value, bool) else base64.b64decode(value)
                for value in fields))
        print('read')
    except Refused as error:
        print(error)
close()
`;
  const result = spawnSync('python3', ['-B', '-c', code, check], {
    cwd: fileURLToPath(new URL('../tools/second-reader/', import.meta.url)),
    input: JSON.stringify(inputs.map(fields =>
      fields.map(value => Buffer.isBuffer(value) ? value.toString('base64') : value))),
    encoding: 'utf8',
  });
  assert.equal(result.status, 0, result.stderr || String(result.error));
  return result.stdout.trimEnd().split('\n');
}

function resultOf(check) {
  try {
    check();
    return 'read';
  } catch ({message}) {
    return message.split('\n')[0];
  }
}

function changed(bytes, changes) {
  for (const {at, remove, insertHex} of [...changes].reverse())
    bytes = Buffer.concat([bytes.subarray(0, at), Buffer.from(insertHex, 'hex'),
      bytes.subarray(at + remove)]);
  return bytes;
}

test('the vector states synthetic times, its inputs and a rule for each result', () => {
  assert.deepEqual([vector.issuedByTsa, vector.timesAreSynthetic], [false, true]);
  assert.equal(vector.rsaResponseSha256, digest(response));
  assert.deepEqual(new Set([...vector.cases, ...vector.rsa].map(({expected}) => expected)),
    new Set(['read', ...Object.keys(vector.rules)]));
  assert.equal(new Set([...vector.cases, ...vector.rsa].map(({id}) => id)).size, vector.rsa.length);
});

test('a token is read only with one attribute of each type, one value and its own algorithms', async context => {
  for (const {id, genTime, tokenDerSha256, tokenDerBase64, expected} of
      present('timestamp-signed-attributes.json', 'cases', vector.cases))
    await context.test(id, () => {
      const token = base64(tokenDerBase64);
      assert.equal(digest(token), tokenDerSha256);
      const check = () => checkFixedToken(token, operation, base64(vector.rootDerBase64));
      if (expected === 'read') assert.equal(check().genTime, genTime);
      else assert.throws(check, ({message}) => message.split('\n')[0] === errors[expected]);
    });
});

test('both readers require DER object identifiers for signed attribute types', async context => {
  const identifiers = [
    ['empty', '', 'DER structure'],
    ['unterminated', '80', 'DER structure'],
    ['high-bit', '81', 'DER structure'],
    ['non-minimal', '80883702', 'DER structure'],
    ['multi-byte', '8837818002', 'read'],
  ];
  const cases = identifiers.flatMap(([id, type, expected]) => {
    const {tokenDerBase64} = issue(operation, '20261201000000Z', '01', undefined, {
      attributes: list => [...list, signedAttribute(type, Buffer.from('0500', 'hex'))],
    });
    const plain = issue(operation, '20261201000000Z', '01');
    const outer = elements(base64(plain.tokenDerBase64))[0];
    const [kind, wrapped] = elements(outer.content);
    const data = elements(elements(wrapped.content)[0].content).map(node => node.raw);
    data[1] = der(0x31, der(0x30, der(0x06, Buffer.from(type, 'hex'))));
    return [
      {id, expected, tokenDerBase64},
      {id: 'digest set ' + id, expected,
        tokenDerBase64: der(0x30, kind.raw, der(0xa0, der(0x30, ...data))).toString('base64')},
    ];
  });
  const results = pythonResults('token', cases.map(({tokenDerBase64}) =>
    [base64(tokenDerBase64), operation, root.certificate]));
  for (const [index, {id, tokenDerBase64, expected}] of cases.entries())
    await context.test(id, () => {
      const first = resultOf(() => checkFixedToken(base64(tokenDerBase64), operation, root.certificate));
      assert.deepEqual([first, results[index]], [expected, expected]);
    });
});

test('the purpose readers reject malformed extension OIDs in both modes', async context => {
  const fields = der(0xa3, der(0x30, timestampingExtension));
  const malformed = der(0xa3, der(0x30, timestampingExtension, malformedExtension));
  const modes = [false, true];
  const results = pythonResults('purpose', modes.flatMap(rsa => [[fields, rsa], [malformed, rsa]]));
  for (const [index, rsa] of modes.entries())
    await context.test(rsa ? 'RSA' : 'ML-DSA', () => {
      assert.deepEqual([resultOf(() => checkPurpose(fields, {rsa})), results[2 * index]],
        ['read', 'read']);
      assert.deepEqual([resultOf(() => checkPurpose(malformed, {rsa})), results[2 * index + 1]],
        ['certificate purpose', 'certificate purpose']);
    });
});

test('the purpose readers reject empty extension entries in both modes', async context => {
  const cases = [false, true].flatMap(rsa => ['3000', '0500', '3100'].map(entry => ({rsa, entry,
    fields: der(0xa3, der(0x30, timestampingExtension, hex(entry))),
  })));
  const results = pythonResults('purpose', cases.map(({fields, rsa}) => [fields, rsa]));
  for (const [index, {rsa, entry, fields}] of cases.entries())
    await context.test(`${rsa ? 'RSA' : 'ML-DSA'} ${entry}`, () => assert.deepEqual([
      resultOf(() => checkPurpose(fields, {rsa})), results[index],
    ], ['certificate purpose', 'certificate purpose']));
});

test('the RSA response readers check OIDs before proceeding to later rules', async context => {
  const cases = [
    ['stored response', response, 'read', 'read'],
    ['extension type', withDerContent(response, [...rsaSignedData, 3, 0, 0, 7, 0],
      addMalformedExtension), 'certificate-purpose', 'RSA certificate purpose'],
  ];
  const attributes = [...rsaSignedData, 4, 0, 3];
  for (const [id, oid] of [['empty', ''], ['unterminated', '80'], ['high-bit', '81'],
    ['non-minimal', '80883702'],
    ['multi-byte', '8837818002']]) {
    const valid = id === 'multi-byte';
    cases.push([
      'attribute type ' + id,
      withDerContent(response, attributes, content => Buffer.concat(
        [...elements(content).map(({raw}) => raw), signedAttribute(oid, hex('0500'))].sort(Buffer.compare))),
      valid ? 'signature' : 'signed-attributes', valid ? 'RSA signature' : 'RSA signed attributes',
    ], [
      'digest set ' + id,
      withDerContent(response, [...rsaSignedData, 1], () => der(0x30, der(0x06, hex(oid)))),
      valid ? 'read' : 'token-form', valid ? 'read' : 'RSA token form',
    ]);
  }
  const results = pythonResults('response', cases.map(([, bytes]) => [bytes, request, covered, rsaRoot]));
  for (const [index, [id, bytes, js, py]] of cases.entries())
    await context.test(id, () => assert.deepEqual([
      resultOf(() => readRsaResponse({response: bytes, request, covered, root: rsaRoot})), results[index],
    ], [js, py]));
});

test('malformed digest set lengths have the token structure reason', async context => {
  const token = base64(issue(operation, '20261201000000Z', '01').tokenDerBase64);
  // The last entry is a set whose second member has a malformed identifier.
  const malformed = ['30020601', '30', '1f00', '3080', '300306012a3003060181'];
  const mlTokens = malformed.map(text => withDerContent(token, [0, 1, 0, 1], () => hex(text)));
  const rsaResponses = malformed.map(text =>
    withDerContent(response, [...rsaSignedData, 1], () => hex(text)));
  const mlResults = pythonResults('token', mlTokens.map(bytes => [bytes, operation, root.certificate]));
  const rsaResults = pythonResults('response', rsaResponses.map(bytes => [bytes, request, covered, rsaRoot]));
  for (const [index, text] of malformed.entries()) {
    await context.test('ML-DSA ' + text, () => assert.deepEqual([
      resultOf(() => checkFixedToken(mlTokens[index], operation, root.certificate)), mlResults[index],
    ], ['DER structure', 'DER structure']));
    await context.test('RSA ' + text, () => assert.deepEqual([
      resultOf(() => readRsaResponse({response: rsaResponses[index], request, covered, root: rsaRoot})),
      rsaResults[index],
    ], ['token-form', 'RSA token form']));
  }
});

test('ML-DSA readers check digest identifiers after the version and before the encapsulated type', async context => {
  const token = base64(issue(operation, '20261201000000Z', '01').tokenDerBase64);
  const signedData = [0, 1, 0];
  const badDigest = withDerContent(token, [...signedData, 1], () => der(0x30, der(0x06, hex('81'))));
  const cases = [
    ['wrong version and malformed digest identifier',
      withDerContent(badDigest, [...signedData, 0], () => hex('01')), 'signed data version'],
    ['malformed digest identifier and wrong encapsulated type',
      withDerContent(badDigest, [...signedData, 2, 0], () => hex('2a864886f70d010701')), 'DER structure'],
  ];
  const results = pythonResults('token', cases.map(([, bytes]) => [bytes, operation, root.certificate]));
  for (const [index, [id, bytes, expected]] of cases.entries())
    await context.test(id, () => assert.deepEqual([
      resultOf(() => checkFixedToken(bytes, operation, root.certificate)), results[index],
    ], [expected, expected]));
});

test('the ML-DSA-87 token reader checks the actual token bytes', () => {
  const {tokenDerBase64} = issue(operation, '20261201000000Z', '01');
  const token = base64(tokenDerBase64);
  const changed = Buffer.from(token);
  changed[changed.length - 1] ^= 1;
  const check = () => checkFixedToken(changed, operation, root.certificate);
  assert.throws(check, /CMS signature/);
  for (const key of ['buffer', 'byteOffset', 'byteLength'])
    Object.defineProperty(changed, key, {value: token[key]});
  assert.throws(check, /CMS signature/);
});

test('the RSA response reader checks the actual response bytes', () => {
  const changed = Buffer.from(response);
  changed[changed.length - 1] ^= 1;
  const check = () => readRsaResponse({response: changed, request: base64(stored.requestDerBase64),
    covered: base64(responses.coveredBase64[stored.covered]), root: base64(responses.rootsDerBase64.root)});
  assert.throws(check, {message: 'signature'});
  for (const key of ['buffer', 'byteOffset', 'byteLength'])
    Object.defineProperty(changed, key, {value: response[key]});
  assert.throws(check, {message: 'signature'});
});

test('the superseded result is in its vector and is another refusal now', () => {
  assert.equal(vector.superseded.length, 1);
  const [{vector: name, group, id, stated, expected}] = vector.superseded;
  assert(![stated, expected].includes('read') && stated !== expected);
  const list = present(name, group, JSON.parse(read(name))[group]);
  assert.equal(list.find(item => item.id === id).expected, expected);
});

// A change breaks the signature, so the name of the result shows the rule.
test('an RSA response follows the same rules for its attributes', async context => {
  for (const {id, changes, expected} of
      present('timestamp-signed-attributes.json', 'rsa', vector.rsa))
    await context.test(id, () => {
      const check = () => readRsaResponse({response: changed(response, changes),
        request: base64(stored.requestDerBase64), covered: base64(responses.coveredBase64[stored.covered]),
        root: base64(responses.rootsDerBase64.root)});
      if (expected === 'read') check();
      else assert.throws(check, {message: expected});
    });
});
