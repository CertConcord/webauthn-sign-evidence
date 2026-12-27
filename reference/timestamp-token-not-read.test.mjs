import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import test from 'node:test';
import {checkFixedToken, elements, limits} from './fixed-timestamp-token.mjs';
import {chainInput, revocationInput, tokenChain} from './token-chain.mjs';

const read = name => readFileSync(new URL('../vectors/' + name, import.meta.url));
const vector = JSON.parse(read('timestamp-token-not-read.json'));
const fields = JSON.parse(read(vector.fieldTokens.source));
const operation = read('operation-evidence.json');
const base64 = value => Buffer.from(value, 'base64');
const deadline = vector.operationDeadline;

// The limit in the error of the first token of the chain that is refused, if there is one.
function limitOf(input) {
  try {
    const roots = [...input.chain.slice(1).map(({record}) =>
      base64(JSON.parse(record).rootCertificateDerBase64)), input.lastRoot];
    for (const [index, {token, record}] of input.chain.entries())
      checkFixedToken(token, index === 0 ? input.record : record, roots[index]);
  } catch (error) {
    return error.limit;
  }
}

test('each chain gives the recorded result and says whether its token was read', async context => {
  for (const {id, expected, unread, limit, validationTime, revocations, ...evidence} of vector.cases)
    await context.test(id, () => {
      const input = chainInput(vector, {record: 'operation', ...evidence}, {operation});
      const {result, unread: told} = tokenChain({...input, deadline, validationTime,
        revocations: revocationInput(vector, revocations)});
      assert.deepEqual([result, told], [expected, unread]);
      assert.equal(unread, limit !== undefined);
      if (expected === 'token-not-verified') assert.equal(limitOf(input), limit);
      assert(!unread || result === 'token-not-verified');
    });
});

test('the tokens with other fields give the recorded limits', async context => {
  const root = base64(fields.trustAnchorDerBase64);
  for (const {id, token: {tokenDerBase64}} of fields.tokens)
    await context.test(id, () => {
      const token = base64(tokenDerBase64);
      const limit = vector.fieldTokens.limits[id];
      const {result, unread} = tokenChain({record: operation, chain: [{token}], lastRoot: root,
        trusted: [root], deadline, validationTime: '2026-12-15T00:00:00Z'});
      assert.deepEqual([result, unread],
        [id === 'control' ? 'counts' : 'token-not-verified', limit !== undefined]);
      assert.equal(limitOf({chain: [{token}], record: operation, lastRoot: root}), limit);
    });
});

test('the digest algorithm and the signature algorithm of the signer decide together', async context => {
  const {token: name, digestAlgorithmAt, signatureAlgorithmAt} = vector.algorithmChanges;
  const root = base64(vector.rootsDerBase64.first);
  for (const {id, expected, unread, limit, digestAlgorithmHex, signatureAlgorithmHex} of vector.algorithms)
    await context.test(id, () => {
      const token = base64(vector.tokens[name].tokenDerBase64);
      Buffer.from(digestAlgorithmHex, 'hex').copy(token, digestAlgorithmAt);
      Buffer.from(signatureAlgorithmHex, 'hex').copy(token, signatureAlgorithmAt);
      const input = {record: operation, chain: [{token}], lastRoot: root, trusted: [root], deadline,
        validationTime: '2026-12-15T00:00:00Z'};
      const chain = tokenChain(input);
      assert.deepEqual([chain.result, chain.unread, limitOf(input)], [expected, unread, limit]);
    });
});

test('the vector pins the tokens and has a case for each limit of the reader', () => {
  for (const {tokenDerSha256, tokenDerBase64} of Object.values(vector.tokens))
    assert.equal(createHash('sha256').update(base64(tokenDerBase64)).digest('hex'), tokenDerSha256);
  const named = [vector.limitsBeforeTheSignature, vector.limitsAfterTheSignature].flatMap(Object.keys);
  assert.deepEqual([...named].sort(), [...limits].sort());
  const used = new Set([...vector.cases.flatMap(({limit}) => limit ?? []),
    ...Object.values(vector.fieldTokens.limits)]);
  assert.deepEqual([...used].sort(), [...named].sort());
});

// Every limit after the signature needs a verified signature: the same form with a false one has none.
test('a limit after the signature is not given for a false signature', () => {
  const after = Object.keys(vector.limitsAfterTheSignature);
  for (const [id, limit] of Object.entries(vector.fieldTokens.limits)) {
    const token = base64(fields.tokens.find(item => item.id === id).token.tokenDerBase64);
    token[token.length - 1] ^= 1;
    const seen = limitOf({chain: [{token}], record: operation, lastRoot: base64(fields.trustAnchorDerBase64)});
    assert.equal(seen, after.includes(limit) ? undefined : limit, id);
  }
});

// assert.deepEqual writes a comparison of both lists into its message, which can take many
// seconds for the lists of a changed token. Such an error has generated text or a diff.
test('no list of a token goes into the message of an error', () => {
  const root = base64(fields.trustAnchorDerBase64);
  const token = base64(fields.tokens[0].token.tokenDerBase64);
  const der = (tag, content) => {
    const size = content.length.toString(16);
    const length = Buffer.from(size.padStart(size.length + size.length % 2, '0'), 'hex');
    return Buffer.concat([content.length < 0x80 ? Buffer.of(tag) : Buffer.of(tag, 0x80 | length.length), length, content]);
  };
  const [type, wrapped] = elements(elements(token)[0].content);
  const many = Buffer.alloc(2000, Buffer.of(5, 0));
  const parts = elements(elements(wrapped.content)[0].content).map(node => node.raw);
  const signer = elements(elements(elements(parts[4])[0].content)[0].content).map(node => node.raw);
  const signed = list => der(0x30, Buffer.concat([type.raw, der(0xa0, der(0x30, Buffer.concat(list)))]));
  const places = {
    contentInfo: der(0x30, many),
    signedData: signed([many]),
    content: signed(parts.with(2, der(0x30, many))),
    certificates: signed(parts.with(3, der(0xa0, many))),
    signerInfos: signed(parts.with(4, der(0x31, many))),
    signerInfo: signed(parts.with(4, der(0x31, der(0x30, many)))),
    attribute: signed(parts.with(4, der(0x31, der(0x30,
      Buffer.concat(signer.with(3, der(0xa0, der(0x30, many)))))))),
  };
  for (const [place, changed] of Object.entries(places))
    assert.throws(() => checkFixedToken(changed, operation, root), error => {
      assert.equal(error.message, 'DER structure', place);
      assert.equal(error.limit, undefined, place);
      return true;
    });
});
