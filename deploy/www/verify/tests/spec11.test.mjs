// draft-ietf-dkim-dkim2-spec-11: nistp384-sha384 (§3.4), localpass (§13.1,
// §14.1, §14.2) and the From rule for a changed body (§11.2, §14.8), through
// verifyMessage(). The shared vectors (vectors/spec-11.json) are judged the
// same way by every implementation.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import { spawnSync } from 'node:child_process';
import { selectKeyRecord } from '../doh.js';
import { verifyMessage } from '../verify.js';
import { verifyP384 } from '../crypto.js';
import { signChain as sign, newKeyPair, publicKeyB64, T } from './sign-chain.mjs';

const here = dirname(fileURLToPath(import.meta.url));
const repoRoot = join(here, '..', '..', '..', '..');
const dns = JSON.parse(readFileSync(join(repoRoot, 'dns.json'), 'utf8'));
const txts = (domain, name) => (dns[domain.toLowerCase()]?.[name] || [])
  .filter(([type]) => type.toLowerCase() === 'txt').map(([, value]) => value);
const dnsKey = async (selector, domain) => selectKeyRecord(txts(domain, `${selector}._domainkey`));
const dnsPolicy = async (domain) => txts(domain, '_domainkey');

// --- the shared vectors ------------------------------------------------------

const vectors = JSON.parse(readFileSync(join(repoRoot, 'vectors', 'spec-11.json'), 'utf8'));
for (const c of vectors.cases) {
  test(`vector ${c.name}: ${c.result}${c.detail ? ` "${c.detail}"` : ''}`, async () => {
    const msg = new Uint8Array(readFileSync(join(repoRoot, 'vectors', c.file)));
    const rep = await verifyMessage(msg, {
      fetchKey: dnsKey, fetchPolicy: dnsPolicy, skipTimestamp: true, acceptLocalPass: c.accept_localpass,
    });
    assert.equal(rep.overall, c.result, rep.summary);
    if (c.result === 'localpass') assert.equal(rep.summary, c.detail);
    else if (c.result !== 'pass') assert.equal(rep.errors[0], c.detail);
    assert.equal(rep.fullyVerified, c.result === 'pass');
  });
}

// --- A: nistp384-sha384 --------------------------------------------------------

const { subtle } = globalThis.crypto;
const b64 = (bytes) => Buffer.from(bytes).toString('base64');
const p384 = subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-384' }, true, ['sign', 'verify']);
const p384Raw = async () => new Uint8Array(await subtle.exportKey('raw', (await p384).publicKey));
const INPUT = new TextEncoder().encode('message-instance:m=1\r\n');
const p384Sig = async () => new Uint8Array(
  await subtle.sign({ name: 'ECDSA', hash: 'SHA-384' }, (await p384).privateKey, INPUT));

test('A: verifyP384 takes the 97-octet point and the 96-octet r||s', async () => {
  const pub = await p384Raw();
  const sig = await p384Sig();
  assert.equal(pub.length, 97);
  assert.equal(sig.length, 96);
  assert.equal(await verifyP384(b64(pub), sig, INPUT), true);
  const bad = sig.slice(); bad[0] ^= 0xff;
  assert.equal(await verifyP384(b64(pub), bad, INPUT), false);
});

test('A: a signature that is not 96 octets is incorrect (a DER one included)', async () => {
  const pub = b64(await p384Raw());
  const sig = await p384Sig();
  // SEQUENCE { INTEGER r, INTEGER s }, each with a leading zero octet.
  const der = new Uint8Array([0x30, 102, 0x02, 49, 0, ...sig.slice(0, 48), 0x02, 49, 0, ...sig.slice(48)]);
  for (const s of [sig.slice(0, 95), new Uint8Array([...sig, 0]), der]) {
    assert.equal(await verifyP384(pub, s, INPUT), false);
  }
});

test('A: a p= that is not the uncompressed point on the curve is malformed', async () => {
  const pub = await p384Raw();
  const sig = await p384Sig();
  const offCurve = pub.slice(); offCurve[96] ^= 0x01;
  const compressed = new Uint8Array([0x02 | (pub[96] & 1), ...pub.slice(1, 49)]);
  const spki = new Uint8Array(await subtle.exportKey('spki', (await p384).publicKey));
  for (const [what, key] of [
    ['96 octets', pub.slice(0, 96)], ['98 octets', new Uint8Array([...pub, 0])],
    ['a compressed point', compressed], ['a SubjectPublicKeyInfo', spki],
    ['a point off the curve', offCurve], ['all zero', new Uint8Array(97)],
    ['first octet not 0x04', new Uint8Array([0x06, ...pub.slice(1)])],
  ]) {
    await assert.rejects(verifyP384(b64(key), sig, INPUT), { message: 'key-malformed' }, what);
  }
});

// The shared vector, with the key record replaced.
const P384_MSG = new Uint8Array(readFileSync(join(repoRoot, 'vectors', 'spec-11', 'nistp384.eml')));
const withKey = (key) => verifyMessage(P384_MSG, { fetchKey: async () => key, fetchPolicy: dnsPolicy, skipTimestamp: true });

test('A: a nistp384 key that is malformed is "is malformed"', async () => {
  const rep = await withKey({ k: 'nistp384', p: b64(new Uint8Array(97)) });
  assert.equal(rep.errors[0], 'PERMERROR: DKIM2-Signature i=1 public key nistp384 is malformed');
  assert.equal(rep.overall, 'permerror');
});

test('A: key type and algorithm must agree, in both directions', async () => {
  const mismatch = 'PERMERROR: DKIM2-Signature i=1 public key nistp384 algorithm mismatch';
  for (const k of ['ed25519', 'rsa', 'NISTP384']) {
    const rep = await withKey({ k, p: b64(await p384Raw()) });
    assert.equal(rep.errors[0], mismatch, k);
  }
  // An ed25519-sha256 signature whose key record says nistp384.
  const kp = newKeyPair();
  const msg = await sign([{ fields: [['From', 'a@example.com']], body: 'hi\r\n' }],
    [{ d: 'example.com', m: 1, mf: '<a@example.com>', rt: ['<b@example.net>'] }], kp);
  const rep = await verifyMessage(msg, { now: T, fetchKey: async () => ({ k: 'nistp384', p: b64(await p384Raw()) }) });
  assert.equal(rep.errors[0], 'PERMERROR: DKIM2-Signature i=1 public key sel algorithm mismatch');
});

test('A: the algorithm name is case sensitive', async () => {
  const text = Buffer.from(P384_MSG).toString('latin1').replace('nistp384-sha384', 'NISTP384-SHA384');
  const rep = await verifyMessage(Buffer.from(text, 'latin1'), { fetchKey: dnsKey, fetchPolicy: dnsPolicy, skipTimestamp: true });
  assert.equal(rep.errors[0], 'PERMERROR: DKIM2-Signature i=1 selector nistp384 algorithm unknown');
});

// --- B and C, on chains signed here --------------------------------------------

const keyPair = newKeyPair();
const fetchKey = async () => ({ k: 'ed25519', p: await publicKeyB64(keyPair) });
let policies = {};
const fetchPolicy = async (domain) => {
  const p = policies[domain];
  return typeof p === 'function' ? p() : (p || []);
};
const signChain = (states, hops) => sign(states, hops, keyPair);
const verify = (msg, opts = {}) => verifyMessage(msg, { now: T + 10, fetchKey, fetchPolicy, ...opts });
const edit = (msg, from, to) => Buffer.from(Buffer.from(msg).toString('latin1').replace(from, to), 'latin1');

const BODY = 'hello\r\n';
const NEW_BODY = 'hello\r\n-- \r\nlist footer\r\n';
const FOOTER = [{ c: [1, 1] }];
const ORIG = [['From', 'a@example.com'], ['To', 'list@example.org'], ['Subject', 'hi']];
const LIST = [['From', 'list@example.org'], ['To', 'list@example.org'], ['Subject', 'hi']];
const FROM_RECIPE = { from: [{ d: ['a@example.com'] }] };
const hop1 = { d: 'example.com', m: 1, mf: '<a@example.com>', rt: ['<list@example.org>'] };
const hop2 = (over = {}) => ({ d: 'example.org', m: 2, mf: '<bounce@example.org>', rt: ['<c@example.net>'], ...over });
const hop3 = (over = {}) => ({ d: 'example.net', m: 3, mf: '<c@example.net>', rt: ['<d@example.com>'], ...over });
const lvl = (rep, m) => rep.levels.find((l) => l.kind === 'instance' && l.m === m);
const nullAt = (m) => `Message-Instance m=${m} has a null recipe`;
const unchanged = (m) => `PERMERROR: Message-Instance m=${m} From header field is unchanged`;

function assertLocalpass(rep, m) {
  assert.equal(rep.overall, 'localpass', rep.summary);
  assert.equal(rep.summary, nullAt(m));
  assert.deepEqual(rep.errors, []);
  assert.equal(rep.fullyVerified, false);
}
// §14.2: a Null Recipe set by a domain outside the accept list, at m.
function assertRefused(rep, m, domain) {
  assert.deepEqual(rep.errors, [`PERMERROR: ${nullAt(m)}`], rep.summary);
  assert.equal(rep.overall, 'permerror');
  assert.equal(rep.summary, `PERMERROR: ${nullAt(m)}`);
  assert.equal(rep.fullyVerified, false);
  assert.deepEqual(rep.refusedNullRecipe, { m, domain });
  assert.equal(lvl(rep, m).result, 'permerror');
  assert.equal(lvl(rep, m).detail, `PERMERROR: ${nullAt(m)}`);
}
function assertPrimary(rep, overall, text) {
  assert.equal(rep.errors[0], text, rep.summary);
  assert.equal(rep.overall, overall, rep.summary);
}

test('B: a signed Null Recipe is localpass, naming the instance and the domain that set it', async () => {
  const msg = await signChain([
    { fields: ORIG, body: BODY },
    { fields: ORIG, body: 'a whole new body\r\n', recipe: { b: null } },
  ], [hop1, hop2()]);
  const rep = await verify(msg, { acceptLocalPass: ['example.org'] });
  assertLocalpass(rep, 2);
  assert.deepEqual(rep.nullRecipes, [{ m: 2, domain: 'example.org' }]);
  assert.equal(rep.refusedNullRecipe, undefined);
  assert.equal(lvl(rep, 2).result, 'localpass');
  assert.equal(lvl(rep, 2).undo, 'unrecoverable');
  assert.equal(lvl(rep, 2).body_hash, 'match');
  assert.equal(lvl(rep, 1).result, 'pass');
  assert.equal(lvl(rep, 1).header_hash, 'match');
  assert.equal(lvl(rep, 1).body_hash, 'not-checked');
  for (const l of rep.levels) if (l.kind === 'signature') assert.equal(l.result, 'pass');
});

test('B: a Null Recipe at m=1 is localpass too', async () => {
  const msg = await signChain([{ fields: ORIG, body: BODY, recipe: { b: null } }], [hop1]);
  const rep = await verify(msg, { acceptLocalPass: ['example.com'] });
  assertLocalpass(rep, 1);
  assert.deepEqual(rep.nullRecipes, [{ m: 1, domain: 'example.com' }]);
  assertRefused(await verify(msg, { acceptLocalPass: ['example.org'] }), 1, 'example.com');
});

const NULL_AT_2 = () => signChain([
  { fields: ORIG, body: BODY },
  { fields: ORIG, body: 'a whole new body\r\n', recipe: { b: null } },
], [hop1, hop2()]);

test('B: a Null Recipe set by a domain outside the accept list is a PERMERROR naming it', async () => {
  const msg = await NULL_AT_2();
  for (const [what, opts] of [
    ['no list', {}],
    ['an empty list', { acceptLocalPass: [] }],
    ['another domain', { acceptLocalPass: ['example.com', 'example.net'] }],
    ['the parent domain', { acceptLocalPass: ['org'] }],
    ['a subdomain', { acceptLocalPass: ['lists.example.org'] }],
    ['two trailing dots', { acceptLocalPass: ['example.org..'] }],
    ['acceptAnyLocalPass false', { acceptAnyLocalPass: false }],
  ]) {
    const rep = await verify(msg, opts);
    assertRefused(rep, 2, 'example.org');
    assert.deepEqual(rep.nullRecipes, [{ m: 2, domain: 'example.org' }], what);
    assert.equal(lvl(rep, 2).undo, 'unrecoverable');
    assert.equal(lvl(rep, 2).body_hash, 'match');
    assert.equal(lvl(rep, 1).result, 'pass');
    for (const l of rep.levels) if (l.kind === 'signature') assert.equal(l.result, 'pass');
  }
});

test('B: the accept list matches exactly, ASCII case and one trailing dot ignored', async () => {
  const msg = await NULL_AT_2();
  for (const list of [['EXAMPLE.Org'], ['example.org.'], ['example.com', 'Example.ORG.']]) {
    assertLocalpass(await verify(msg, { acceptLocalPass: list }), 2);
  }
  const upper = await signChain([
    { fields: ORIG, body: BODY },
    { fields: ORIG, body: 'new\r\n', recipe: { b: null } },
  ], [hop1, hop2({ d: 'Example.ORG' })]);
  const rep = await verify(upper, { acceptLocalPass: ['example.org'] });
  assertLocalpass(rep, 2);
  assert.deepEqual(rep.nullRecipes, [{ m: 2, domain: 'Example.ORG' }]);
});

test('B: acceptAnyLocalPass accepts a Null Recipe from every domain', async () => {
  const rep = await verify(await NULL_AT_2(), { acceptAnyLocalPass: true });
  assertLocalpass(rep, 2);
  assert.deepEqual(rep.nullRecipes, [{ m: 2, domain: 'example.org' }]);
});

test('B: with Null Recipes at m=2 and m=3 the lowest is named; each has its own domain', async () => {
  const msg = await signChain([
    { fields: ORIG, body: BODY },
    { fields: ORIG, body: 'new\r\n', recipe: { b: null } },
    { fields: ORIG, body: 'newer\r\n', recipe: { b: null } },
  ], [hop1, hop2(), hop3()]);
  const both = [{ m: 2, domain: 'example.org' }, { m: 3, domain: 'example.net' }];
  const rep = await verify(msg, { acceptLocalPass: ['example.net', 'example.org'] });
  assertLocalpass(rep, 2);
  assert.deepEqual(rep.nullRecipes, both);
  assert.equal(lvl(rep, 3).result, 'localpass');

  // Only the lower one's domain is listed: the upper one is refused.
  const upper = await verify(msg, { acceptLocalPass: ['example.org'] });
  assertRefused(upper, 3, 'example.net');
  assert.deepEqual(upper.nullRecipes, both);
  assert.equal(lvl(upper, 2).result, 'localpass');

  const lower = await verify(msg, { acceptLocalPass: ['example.net'] });
  assertRefused(lower, 2, 'example.org');
  assert.equal(lvl(lower, 3).result, 'localpass');

  const neither = await verify(msg);
  assertRefused(neither, 2, 'example.org');
  assert.equal(lvl(neither, 3).result, 'permerror');
  assert.equal(lvl(neither, 3).detail, `PERMERROR: ${nullAt(3)}`);
});

test('B: one signature over two instances set both Null Recipes', async () => {
  const msg = await signChain([
    { fields: ORIG, body: BODY },
    { fields: ORIG, body: 'new\r\n', recipe: { b: null } },
    { fields: ORIG, body: 'newer\r\n', recipe: { b: null } },
  ], [hop1, hop2({ m: 3 })]);
  const rep = await verify(msg, { acceptLocalPass: ['example.org'] });
  assertLocalpass(rep, 2);
  assert.deepEqual(rep.nullRecipes, [{ m: 2, domain: 'example.org' }, { m: 3, domain: 'example.org' }]);
  assertRefused(await verify(msg, { acceptLocalPass: ['example.com'] }), 2, 'example.org');
});

test('B: a header history forged below a Null Recipe is that fault', async () => {
  // m=2 changes Subject without recording it.
  const msg = await signChain([
    { fields: ORIG, body: BODY },
    { fields: [...ORIG.slice(0, 2), ['Subject', 'changed']], body: 'new\r\n', recipe: { b: null } },
  ], [hop1, hop2()]);
  const rep = await verify(msg);
  assertPrimary(rep, 'fail', 'FAIL: Message-Instance m=1 header hash sha256 mismatch');
  assert.equal(lvl(rep, 1).body_hash, 'not-checked');
});

test('B: a malformed Recipe below a Null Recipe is that fault', async () => {
  const states = (r2) => [
    { fields: ORIG, body: BODY },
    { fields: LIST, body: 'new\r\n', recipe: r2 },
    { fields: LIST, body: 'newer\r\n', recipe: { b: null } },
  ];
  const hops = [hop1, hop2({ rt: ['<c@example.net>'] }), hop3()];
  assertPrimary(await verify(await signChain(states({ h: FROM_RECIPE, b: [{ c: [2, 1] }] }), hops)),
    'permerror', 'PERMERROR: Message-Instance m=2 recipe b[0] is invalid');
  assertPrimary(await verify(await signChain(states({ h: { from: [{ c: [5, 9] }] } }), hops)),
    'permerror', 'PERMERROR: Message-Instance m=2 contains invalid JSON');
});

test('B: a bad signature on a message with a Null Recipe is the signature\'s failure', async () => {
  const msg = await signChain([
    { fields: ORIG, body: BODY },
    { fields: ORIG, body: 'new\r\n', recipe: { b: null } },
  ], [hop1, hop2({ sets: [{ sel: 'sel', bad: true }] })]);
  assertPrimary(await verify(msg), 'fail', 'FAIL: DKIM2-Signature i=2 selector sel incorrect signature');
});

test('B: the body of the instance that holds the Null Recipe is still checked', async () => {
  const msg = await signChain([
    { fields: ORIG, body: BODY },
    { fields: ORIG, body: 'new\r\n', recipe: { b: null } },
  ], [hop1, hop2()]);
  assertPrimary(await verify(edit(msg, /new\r\n$/, 'now\r\n')), 'fail', 'FAIL: Message-Instance m=2 body hash sha256 mismatch');
});

// tests/verify-file.mjs, the verifier CLI the shared runners call.
function cli(file, ...args) {
  const res = spawnSync(process.execPath,
    [join(here, 'verify-file.mjs'), join(repoRoot, 'vectors', 'spec-11', file), ...args], { encoding: 'utf8' });
  return { status: res.status, out: res.stdout.trimEnd() };
}

test('B: the CLI exits 0 for pass and for localpass, 1 for an unlisted Null Recipe', () => {
  assert.equal(cli('nistp384.eml').status, 0);
  assert.deepEqual(cli('localpass.eml', '--accept-localpass', 'Test2.DKIM2.com.'),
    { status: 0, out: 'localpass: Message-Instance m=2 has a null recipe' });
  const refused = { status: 1, out: 'permerror: PERMERROR: Message-Instance m=2 has a null recipe' };
  assert.deepEqual(cli('localpass.eml'), refused);
  assert.deepEqual(cli('localpass.eml', '--accept-localpass', 'test1.dkim2.com', '--accept-localpass', 'dkim2.com'), refused);
  assert.equal(cli('from-unchanged.eml', '--accept-localpass', 'test2.dkim2.com').status, 1);
});

test('C: a changed body with another domain\'s From kept is "From header field is unchanged"', async () => {
  const msg = await signChain([
    { fields: ORIG, body: BODY },
    { fields: ORIG, body: NEW_BODY, recipe: { b: FOOTER } },
  ], [hop1, hop2()]);
  const rep = await verify(msg);
  assertPrimary(rep, 'permerror', unchanged(2));
  assert.equal(lvl(rep, 2).result, 'permerror');
  assert.equal(lvl(rep, 2).detail, unchanged(2));
});

test('C: From changed in the same instance passes', async () => {
  const msg = await signChain([
    { fields: ORIG, body: BODY },
    { fields: LIST, body: NEW_BODY, recipe: { h: FROM_RECIPE, b: FOOTER } },
  ], [hop1, hop2()]);
  const rep = await verify(msg);
  assert.equal(rep.overall, 'pass', rep.summary);
});

test('C: a From kept that is Authentic for the hop that changed the body passes', async () => {
  // The From domain changes its own message; so does a parent of it.
  for (const [from, d] of [['a@example.com', 'example.com'], ['a@mail.example.com', 'example.com']]) {
    const fields = [['From', from], ['Subject', 'hi']];
    const msg = await signChain([
      { fields, body: BODY },
      { fields, body: NEW_BODY, recipe: { b: FOOTER } },
    ], [{ d, m: 1, mf: `<a@${d}>`, rt: [`<list@${d}>`] }, hop2({ d, mf: `<bounce@${d}>` })]);
    const rep = await verify(msg);
    assert.equal(rep.overall, 'pass', `${from}: ${rep.summary}`);
  }
});

test('C: d= below the From domain needs that domain\'s policy', async () => {
  // From a@example.com, body changed by d=lists.example.com. i=1
  // (d=example.com) needs no policy, so only the From rule looks it up.
  const msg = await signChain([
    { fields: ORIG, body: BODY },
    { fields: ORIG, body: NEW_BODY, recipe: { b: FOOTER } },
  ], [{ ...hop1, rt: ['<list@lists.example.com>'] },
    hop2({ d: 'lists.example.com', mf: '<bounce@lists.example.com>' })]);
  policies = {};
  assert.equal((await verify(msg)).overall, 'pass');
  policies = { 'example.com': ['v=DKIM1; f=strict'] };
  assertPrimary(await verify(msg), 'permerror', unchanged(2));
  policies = { 'example.com': ['v=DKIM1', 'v=DKIM1'] };
  assertPrimary(await verify(msg), 'permerror', unchanged(2));
  policies = { 'example.com': () => { throw new Error('timeout'); } };
  assertPrimary(await verify(msg), 'temperror', 'TEMPERROR: DKIM2-Signature i=2 policy for example.com unavailable');
  policies = {};
});

test('C: m=1, a header-only change and a Null Recipe are exempt', async () => {
  const subject = [['From', 'a@example.com'], ['To', 'list@example.org'], ['Subject', '[list] hi']];
  const m1 = await signChain([{ fields: ORIG, body: BODY, recipe: { b: FOOTER } }],
    [{ ...hop1, d: 'example.org', mf: '<bounce@example.org>' }]);
  // m=1 with another domain's From fails the Authentic From check, never this one.
  assertPrimary(await verify(m1), 'fail', 'FAIL: DKIM2-Signature i=1 matching From is not authentic');
  const headerOnly = await signChain([
    { fields: ORIG, body: BODY },
    { fields: subject, body: BODY, recipe: { h: { subject: [{ d: ['hi'] }] } } },
  ], [hop1, hop2()]);
  assert.equal((await verify(headerOnly)).overall, 'pass');
  const nullRecipe = await signChain([
    { fields: ORIG, body: BODY },
    { fields: ORIG, body: NEW_BODY, recipe: { b: null } },
  ], [hop1, hop2()]);
  assert.equal((await verify(nullRecipe, { acceptLocalPass: ['example.org'] })).overall, 'localpass');
});

test('C: a From changed in a later instance does not excuse the one that changed the body', async () => {
  const msg = await signChain([
    { fields: ORIG, body: BODY },
    { fields: ORIG, body: NEW_BODY, recipe: { b: FOOTER } },
    { fields: LIST, body: NEW_BODY, recipe: { h: FROM_RECIPE } },
  ], [hop1, hop2({ m: 3 })]);
  assertPrimary(await verify(msg), 'permerror', unchanged(2));
});

test('C: the lowest signature, then the lowest instance, is named', async () => {
  const body3 = NEW_BODY + 'more\r\n';
  const two = [{ c: [1, 3] }];
  const msg = await signChain([
    { fields: ORIG, body: BODY },
    { fields: ORIG, body: NEW_BODY, recipe: { b: FOOTER } },
    { fields: ORIG, body: body3, recipe: { b: two } },
  ], [hop1, hop2(), hop3()]);
  assertPrimary(await verify(msg), 'permerror', unchanged(2));
  const one = await signChain([
    { fields: ORIG, body: BODY },
    { fields: ORIG, body: NEW_BODY, recipe: { b: FOOTER } },
    { fields: ORIG, body: body3, recipe: { b: two } },
  ], [hop1, hop2({ m: 3 })]);
  assertPrimary(await verify(one), 'permerror', unchanged(2));
});

test('C: every other error comes first', async () => {
  const states = [
    { fields: ORIG, body: BODY },
    { fields: ORIG, body: NEW_BODY, recipe: { b: FOOTER } },
  ];
  // A bad signature.
  assertPrimary(await verify(await signChain(states, [hop1, hop2({ sets: [{ sel: 'sel', bad: true }] })])),
    'fail', 'FAIL: DKIM2-Signature i=2 selector sel incorrect signature');
  // An expired signature.
  const rep = await verifyMessage(await signChain(states, [hop1, hop2()]), { now: T + 15 * 86400, fetchKey, fetchPolicy });
  assertPrimary(rep, 'fail', 'FAIL: DKIM2-Signature i=1 signature expired');
  // A hash mismatch.
  assertPrimary(await verify(edit(await signChain(states, [hop1, hop2()]), 'list footer', 'list f00ter')),
    'fail', 'FAIL: Message-Instance m=2 body hash sha256 mismatch');
  // A From that is not Authentic at a later signature: m=3 changes From to
  // one that is not i=3's.
  const later = await signChain([
    ...states,
    { fields: LIST, body: NEW_BODY, recipe: { h: FROM_RECIPE } },
  ], [hop1, hop2(), hop3()]);
  assertPrimary(await verify(later), 'fail', 'FAIL: DKIM2-Signature i=3 matching From is not authentic');
  // A policy lookup of the Authentic From check that fails, at a later signature.
  const net = [['From', 'x@example.net'], ['To', 'list@example.org'], ['Subject', 'hi']];
  const policy = await signChain([
    ...states,
    { fields: net, body: NEW_BODY, recipe: { h: FROM_RECIPE } },
  ], [hop1, hop2({ rt: ['<c@sub.example.net>'] }), hop3({ d: 'sub.example.net', mf: '<c@sub.example.net>' })]);
  policies = { 'example.net': ['v=DKIM1; f=strict'] };
  assertPrimary(await verify(policy), 'fail', 'FAIL: DKIM2-Signature i=3 From example.net forbids subdomain signing');
  policies = {};
});

test('C: a Null Recipe elsewhere does not hide an unchanged From', async () => {
  const msg = await signChain([
    { fields: ORIG, body: BODY },
    { fields: ORIG, body: NEW_BODY, recipe: { b: FOOTER } },
    { fields: ORIG, body: 'rewritten\r\n', recipe: { b: null } },
  ], [hop1, hop2(), hop3()]);
  assertPrimary(await verify(msg), 'permerror', unchanged(2));
});
