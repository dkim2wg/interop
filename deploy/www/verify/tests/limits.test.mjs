// Two local limits (not the draft's): no header field over MAX_FIELD_LENGTH
// octets, and no DKIM2-Signature rt= of more than MAX_RECIPIENTS addresses.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { verifyMessage } from '../verify.js';
import { MAX_FIELD_LENGTH, MAX_RECIPIENTS } from '../parse.js';
import { bytesToBinary, binaryToBytes, textToBinary } from '../b64.js';
import { signChain, newKeyPair, publicKeyB64, T } from './sign-chain.mjs';

const NOW = T + 3600;
const kp = newKeyPair();
const pub = await publicKeyB64(kp);
const fetchKey = async () => ({ k: 'ed25519', p: pub });

const sign = (rt) => signChain(
  [{ fields: [['From', 'a@example.com'], ['Subject', 'limits']], body: 'hi\r\n' }],
  [{ d: 'example.com', mf: '<a@example.com>', rt }], kp);
const MSG = await sign(['<b@example.org>']);

// The message with one more header field (a binary string: one code unit
// per octet), put just before the body. X-* is in no header hash.
function withField(msg, fieldBin) {
  const bin = bytesToBinary(msg);
  const sep = bin.indexOf('\r\n\r\n');
  return binaryToBytes(bin.slice(0, sep + 2) + fieldBin + '\r\n' + bin.slice(sep + 2));
}
// An X-Long field of exactly n octets, name through last octet, folded
// every `fold` octets of value when fold is given.
function longField(n, fold) {
  let f = 'X-Long: ';
  let line = f.length;
  while (f.length < n) {
    if (fold && line >= fold && n - f.length > 3) { f += '\r\n '; line = 1; } else { f += 'a'; line++; }
  }
  assert.equal(f.length, n, 'field built to its length');
  return f;
}

test('constants', () => {
  assert.equal(MAX_FIELD_LENGTH, 65536);
  assert.equal(MAX_RECIPIENTS, 100);
});

test('the signed message passes on its own', async () => {
  const rep = await verifyMessage(MSG, { now: NOW, fetchKey });
  assert.equal(rep.overall, 'pass', rep.summary);
});

for (const fold of [0, 78]) {
  const how = fold ? 'folded' : 'unfolded';
  test(`a ${how} field of ${65536} octets passes`, async () => {
    const rep = await verifyMessage(withField(MSG, longField(65536, fold)), { now: NOW, fetchKey });
    assert.equal(rep.overall, 'pass', rep.summary);
  });
  test(`a ${how} field of ${65537} octets is a PERMERROR`, async () => {
    const rep = await verifyMessage(withField(MSG, longField(65537, fold)), { now: NOW, fetchKey });
    assert.equal(rep.overall, 'permerror');
    assert.equal(rep.errors[0], 'PERMERROR: header field too long');
  });
}

test('a long DKIM2 field counts too, before its own content is checked', async () => {
  const bin = bytesToBinary(MSG).replace('Message-Instance: m=1;', `Message-Instance: m=1; x=${'a'.repeat(65536)};`);
  const rep = await verifyMessage(binaryToBytes(bin), { now: NOW, fetchKey });
  assert.equal(rep.errors[0], 'PERMERROR: header field too long');
});

test('a field is measured in octets, not characters', async () => {
  // 'é' is two octets in UTF-8: 30000 of them make 60000+ octets.
  const value = 'é'.repeat(32765); // 65530 octets
  const at = 'X-Utf8: ' + value; // 8 + 65530 = 65538 octets, 32773 characters
  const rep = await verifyMessage(withField(MSG, textToBinary(at)), { now: NOW, fetchKey });
  assert.equal(rep.errors[0], 'PERMERROR: header field too long');
  // As pasted text (a string) too.
  const text = bytesToBinary(MSG);
  const sep = text.indexOf('\r\n\r\n');
  const pasted = text.slice(0, sep + 2) + at + '\r\n' + text.slice(sep + 2);
  const rep2 = await verifyMessage(pasted, { now: NOW, fetchKey });
  assert.equal(rep2.errors[0], 'PERMERROR: header field too long');
  // 65536 octets of them passes.
  const ok = 'X-Utf8: ' + 'é'.repeat(32764); // 8 + 65528
  const rep3 = await verifyMessage(withField(MSG, textToBinary(ok)), { now: NOW, fetchKey });
  assert.equal(rep3.overall, 'pass', rep3.summary);
});

test('a malformed header field is reported before a long one', async () => {
  const msg = withField(withField(MSG, longField(65537)), 'not a field');
  const rep = await verifyMessage(msg, { now: NOW, fetchKey });
  assert.equal(rep.errors[0], 'PERMERROR: malformed header field');
});

test('the long field comes before the chain structure', async () => {
  const bin = bytesToBinary(withField(MSG, longField(65537))).replace(/m=1; t=/, 'm=2; t=');
  const rep = await verifyMessage(binaryToBytes(bin), { now: NOW, fetchKey });
  assert.equal(rep.errors[0], 'PERMERROR: header field too long');
});

test('no key is fetched for a message with a long field', async () => {
  let calls = 0;
  const rep = await verifyMessage(withField(MSG, longField(65537)), { now: NOW, dohFetch: async () => { calls++; throw new Error('no'); } });
  assert.equal(rep.errors[0], 'PERMERROR: header field too long');
  assert.equal(calls, 0);
});

test('a message with no DKIM2 field is none, however long its fields', async () => {
  const msg = textToBinary(`From: a@example.com\r\n${longField(70000)}\r\n\r\nhi\r\n`);
  const rep = await verifyMessage(binaryToBytes(msg), { now: NOW, fetchKey });
  assert.equal(rep.overall, 'none');
});

const rcpts = (n) => Array.from({ length: n }, (_, k) => `<r${k}@example.org>`);

test(`an rt= of ${100} recipients passes`, async () => {
  const rep = await verifyMessage(await sign(rcpts(100)), { now: NOW, fetchKey });
  assert.equal(rep.overall, 'pass', rep.summary);
});

test(`an rt= of ${101} recipients is a PERMERROR, with no key lookup`, async () => {
  const msg = await sign(rcpts(101));
  let calls = 0;
  const rep = await verifyMessage(msg, { now: NOW, dohFetch: async () => { calls++; throw new Error('no'); } });
  assert.equal(rep.overall, 'permerror');
  assert.equal(rep.errors[0], 'PERMERROR: DKIM2-Signature i=1 has more than 100 recipients');
  assert.equal(calls, 0);
});

test('a bad rt= entry is a syntax error before the count', async () => {
  const bin = bytesToBinary(await sign(rcpts(101))).replace(/rt=/, 'rt=!!!!,');
  const rep = await verifyMessage(binaryToBytes(bin), { now: NOW, fetchKey });
  assert.equal(rep.errors[0], 'PERMERROR: DKIM2-Signature i=1 syntax error');
});

test('too many recipients comes before too many signatures', async () => {
  const many = Array.from({ length: 9 }, (_, n) => `x${n}:ed25519-sha256:AAAA`).join(',');
  const bin = bytesToBinary(await sign(rcpts(101))).replace(/s=sel:ed25519-sha256:/, `s=${many},sel:ed25519-sha256:`);
  const rep = await verifyMessage(binaryToBytes(bin), { now: NOW, fetchKey });
  assert.equal(rep.errors[0], 'PERMERROR: DKIM2-Signature i=1 has more than 100 recipients');
});

// Where the limit sits, as in every implementation: after every syntax
// error and the exploded flag, before the duplicate Selector.
test('an s= value that is not base64 is a syntax error before the count', async () => {
  const bin = bytesToBinary(await sign(rcpts(101))).replace(/(s=sel:ed25519-sha256:)[^;\r\n]*/, '$1!!!!');
  const rep = await verifyMessage(binaryToBytes(bin), { now: NOW, fetchKey });
  assert.equal(rep.errors[0], 'PERMERROR: DKIM2-Signature i=1 syntax error');
});

test('the exploded flag on i=1 comes before the count', async () => {
  const bin = bytesToBinary(await sign(rcpts(101))).replace(/; m=1;/, '; m=1; f=exploded;');
  assert.notEqual(bin, bytesToBinary(await sign(rcpts(101))));
  const rep = await verifyMessage(binaryToBytes(bin), { now: NOW, fetchKey });
  assert.equal(rep.errors[0], 'PERMERROR: DKIM2-Signature i=1 has an exploded flag');
});

test('too many recipients comes before a duplicate Selector', async () => {
  const bin = bytesToBinary(await sign(rcpts(101))).replace(/s=(sel:ed25519-sha256:[^;\r\n]*)/, 's=$1,$1');
  const rep = await verifyMessage(binaryToBytes(bin), { now: NOW, fetchKey });
  assert.equal(rep.errors[0], 'PERMERROR: DKIM2-Signature i=1 has more than 100 recipients');
});
