// The -07 contract (C1-C9) verifier-side shared behaviour tests, as -08 amends
// them (spec08.test.mjs has the rest): U3-U5, K1-K2, F1, C1-C6, A1, A2, A4, T1 and the Review Focus extras,
// through the REAL verifyMessage() entry point on genuinely Ed25519-signed
// chains. The signer-side tests (U1, F2, A3, D1) do not apply: this is a
// verify-only implementation.
//
// Fake DNS: one Ed25519 key, published under every domain the shared table
// names (and nowhere else).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { verifyMessage } from '../verify.js';
import { domainOf, toALabel, relaxedMatch } from '../domain.js';
import { signChain as sign, newKeyPair, publicKeyB64, b64text, T } from './sign-chain.mjs';

const keyPair = newKeyPair();
const DOMAINS = new Set(['example.com', 'example.org', 'example.net', 'other.net',
  'fwd.example.net', 'mail.example.org', 'other.example', 'elsewhere.net',
  'lists.example.org', 'sub.example.com', 'xn--bcher-kva.example']);
async function fetchKey(selector, domain) {
  if (selector !== 'sel' || !DOMAINS.has(domain.toLowerCase())) throw new Error('key-notfound');
  return { k: 'ed25519', p: await publicKeyB64(keyPair) };
}

// See sign-chain.mjs: states[k - 1] is the message at m=k, hops[n - 1] is i=n.
const signChain = (states, hops) => sign(states, hops, keyPair);

const verify = (msg, opts = {}) => verifyMessage(msg, { now: T + 10, fetchKey, ...opts });

const FIELDS = [['From', 'a@example.com'], ['Subject', 'hi']];
const BODY = 'hello\r\n';
const one = (over = {}) => ({ d: 'example.com', m: 1, mf: '<a@example.com>', rt: ['<list@lists.example.org>'], ...over });
const two = (over = {}) => ({ d: 'example.org', m: 2, mf: '<list@lists.example.org>', rt: ['<b@example.net>'], ...over });

// The standard two-hop canvas: i=1 example.com to a list at
// lists.example.org; i=2 the list (example.org) on to b@example.net.
async function twoHop(recipe, { prev = {}, cur = {}, hop1 = {}, hop2 = {} } = {}) {
  return signChain([
    { fields: FIELDS, body: BODY, ...prev },
    { fields: FIELDS, body: BODY, ...cur, recipe },
  ], [one(hop1), two(hop2)]);
}

// A hop that changes the body puts its own address in From (§11.2).
const LIST_FIELDS = [['From', 'list@lists.example.org'], ['Subject', 'hi']];
const FROM_RECIPE = [{ d: ['a@example.com'] }];

function assertPass(rep) { assert.equal(rep.overall, 'pass', rep.summary); }
function assertPerm(rep, text) {
  assert.equal(rep.overall, 'permerror', rep.summary);
  assert.ok(rep.summary.includes(text), `summary ${JSON.stringify(rep.summary)} lacks ${JSON.stringify(text)}`);
}
// -08 §14.3, §14.4, §14.8 (D5): timestamps, Chain of Custody and From
// Authentic are FAIL.
function assertFail(rep, text) {
  assert.equal(rep.overall, 'fail', rep.summary);
  assert.ok(rep.summary.includes(text), `summary ${JSON.stringify(rep.summary)} lacks ${JSON.stringify(text)}`);
}
const INVALID_JSON = 'PERMERROR: Message-Instance m=2 contains invalid JSON';
const STEP = (path) => `PERMERROR: Message-Instance m=2 recipe ${path} is invalid`;

// --- domain.js -----------------------------------------------------------

test('domainOf: text after the last @, lowercased, one trailing dot gone; literals marked', () => {
  assert.deepEqual(domainOf('<A@Example.COM.>'), { domain: 'example.com', literal: false });
  assert.deepEqual(domainOf('<"x@y"@b.example>'), { domain: 'b.example', literal: false });
  assert.deepEqual(domainOf('<x@[192.0.2.1]>'), { domain: '[192.0.2.1]', literal: true });
  assert.deepEqual(domainOf('<>'), { domain: '', literal: false });
});

test('toALabel maps only labels with non-ASCII, via the URL host parser', () => {
  assert.equal(toALabel('bücher.example'), 'xn--bcher-kva.example');
  assert.equal(toALabel('BÜCHER.example'), 'xn--bcher-kva.example');
  assert.equal(toALabel('example.com'), 'example.com');
});

test('relaxedMatch shortens only Parameter1, and a literal never matches', () => {
  assert.equal(relaxedMatch('bounce.a.example.com', 'example.com'), true);
  assert.equal(relaxedMatch('example.com', 'EXAMPLE.com'), true);
  assert.equal(relaxedMatch('example.com', 'a.example.com'), false);
  assert.equal(relaxedMatch('com', 'example.com'), false);
  assert.equal(relaxedMatch('[192.0.2.1]', '[192.0.2.1]'), false);
  assert.equal(relaxedMatch('', ''), false);
});

// --- controls ---------------------------------------------------------------

test('control: the one-hop and two-hop canvases pass', async () => {
  assertPass(await verify(await signChain([{ fields: FIELDS, body: BODY }], [one()])));
  assertPass(await verify(await twoHop({ h: { subject: [{ c: [1, 1] }] } })));
});

// --- U: the "u" Recipe step (C1) --------------------------------------------

// §9/§12.1: r= is optional. A Message-Instance with no Recipes says the
// previous instance is the same message; any difference shows as a hash
// mismatch on the lower instance.
test('a Message-Instance with no r= over an unchanged message passes', async () => {
  const msg = await signChain([{ fields: FIELDS, body: BODY }, { fields: FIELDS, body: BODY }], [one(), two()]);
  assertPass(await verify(msg));
  assertPass(await verify(msg, { undoWalk: true }));
});

test('a Message-Instance with no r= over a changed message is a hash mismatch below it', async () => {
  for (const [cur, want] of [
    [{ fields: [['From', 'a@example.com'], ['Subject', '[list] hi']], body: BODY }, 'FAIL: Message-Instance m=1 header hash sha256 mismatch'],
    [{ fields: FIELDS, body: 'hello\r\n-- footer\r\n' }, 'FAIL: Message-Instance m=1 body hash sha256 mismatch'],
  ]) {
    const msg = await signChain([{ fields: FIELDS, body: BODY }, cur], [one(), two()]);
    for (const undoWalk of [false, true]) {
      const rep = await verify(msg, { undoWalk });
      assert.equal(rep.overall, 'fail', rep.summary);
      assert.equal(rep.summary, want);
    }
  }
});

test('"c" ranges that do not fit the message are "contains invalid JSON" too', async () => {
  for (const recipe of [{ b: [{ c: [1, 2] }] }, { h: { subject: [{ c: [1, 2] }] } }]) {
    assertPerm(await verify(await twoHop(recipe)), INVALID_JSON);
  }
});

// -08 (contract D6): "c" ranges out of order are one invalid step.
test('"c" ranges out of order are "Recipe b[<n>] is invalid"', async () => {
  assertPerm(await verify(await twoHop({ b: [{ c: [1, 1] }, { c: [1, 1] }] })), STEP('b[1]'));
  assertPerm(await verify(await twoHop({ b: [{ c: [2, 1] }] })), STEP('b[0]'));
});

test('U2 (verify side): a "u" step restores a body line of octets 63 61 66 E9', async () => {
  const msg = await twoHop({ h: { from: FROM_RECIPE }, b: [{ u: ['Y2Fm6Q=='] }] }, {
    prev: { body: { bin: 'caf\xe9\r\n' } }, cur: { fields: LIST_FIELDS, body: 'x\r\n' },
  });
  assertPass(await verify(msg));
});

test('Review: a "d" step with valid UTF-8 non-ASCII restores a header and a body line byte-exactly', async () => {
  const msg = await twoHop({ h: { from: FROM_RECIPE, subject: [{ d: ['naïve'] }] }, b: [{ d: ['naïve café'] }] }, {
    prev: { fields: [['From', 'a@example.com'], ['Subject', 'naïve']], body: 'naïve café\r\n' },
    cur: { fields: LIST_FIELDS, body: 'x\r\n' },
  });
  assertPass(await verify(msg));
});

test('U3: "u" with non-zero pad bits (QR==) is an invalid step', async () => {
  assertPerm(await verify(await twoHop({ b: [{ u: ['QR=='] }] })), STEP('b[0]'));
});

// -08 (contract D6): one bad step is "Recipe <path> is invalid".
for (const [label, recipe] of [
  ['U4 old "b" step key', { b: [{ b: ['eA=='] }] }],
  ['U4 step with two keys', { b: [{ c: [1, 1], d: ['x'] }] }],
  ['U4 empty step', { b: [{}] }],
  ['U5 "u" decoding to a CR', { b: [{ u: ['YQ1i'] }] }],
  ['"u" not padded', { b: [{ u: ['YQ'] }] }],
  ['"u" outside the alphabet', { b: [{ u: ['YQ-='] }] }],
  ['"u" with whitespace', { b: [{ u: ['YW Jj'] }] }],
  ['"c" start of 0', { b: [{ c: [0, 1] }] }],
  ['"c" as strings', { b: [{ c: ['1', '1'] }] }],
]) {
  test(`${label} is "Recipe b[0] is invalid"`, async () => {
    assertPerm(await verify(await twoHop(recipe)), STEP('b[0]'));
  });
}

// ... and a fault of the whole document is still "contains invalid JSON".
for (const [label, recipe] of [
  ['U5 empty "h"', { h: {} }],
  ['U5 neither "h" nor "b"', { x: 1 }],
  ['"d" with a lone surrogate', '{"b":[{"d":["caf\\udce9"]}]}'],
  ['Recipe is an array', [{ c: [1, 1] }]],
]) {
  test(`${label} is "contains invalid JSON"`, async () => {
    assertPerm(await verify(await twoHop(recipe)), INVALID_JSON);
  });
}

// --- K: JSON key case (-08 contract D10: strictly lowercase) -----------------

for (const [label, json] of [
  ['K1 upper-case keys', '{"H":{"Subject":[{"C":[1,1]}]}}'],
  ['K2 header names differing only in case', '{"h":{"Subject":[],"subject":[]}}'],
  ['top-level keys differing only in case', '{"b":[{"c":[1,1]}],"B":[{"c":[1,1]}]}'],
  ['step keys differing only in case', '{"b":[{"c":[1,1],"C":[1,1]}]}'],
]) {
  test(`${label}: "contains invalid JSON"`, async () => {
    assertPerm(await verify(await twoHop(json)), INVALID_JSON);
  });
}

// --- F1: f= is a generic flag list (C2) ----------------------------------

test('F1: i=1 f=donotmodify, then a later hop modifies validly: PASS', async () => {
  const msg = await twoHop({ h: { subject: [{ d: ['hi'] }] } }, {
    cur: { fields: [['From', 'a@example.com'], ['Subject', '[list] hi']] },
    hop1: { f: 'donotmodify' },
  });
  assertPass(await verify(msg));
});

// --- C: Chain of Custody (C3/C4) -------------------------------------------

const c1hops = (rt1 = '<list@lists.example.org>', d2 = 'example.org') => [
  one({ rt: [rt1] }), two({ d: d2, mf: '<>', rt: ['<a@example.com>'] })];
const twoStates = [{ fields: FIELDS, body: BODY }, { fields: FIELDS, body: BODY, recipe: { h: { subject: [{ c: [1, 1] }] } } }];

test('C1: an mf=<> hop whose d= relaxed-matches the previous rt= passes', async () => {
  const rep = await verify(await signChain(twoStates, c1hops()));
  assertPass(rep);
  assert.doesNotMatch(rep.summary, /does not match/);
});

test('C1 (Review): an rt= in upper case with a trailing dot still matches', async () => {
  assertPass(await verify(await signChain(twoStates, c1hops('<list@Lists.Example.ORG.>'))));
});

test('C2: an mf=<> hop whose d= is not in the previous rt= fails', async () => {
  assertFail(await verify(await signChain(twoStates, c1hops(undefined, 'other.net'))),
    'FAIL: DKIM2-Signature i=2 d= does not match the rt= of i=1');
});

const c3 = (rt1, d2, d3) => signChain([{ fields: FIELDS, body: BODY }], [
  one({ rt: [rt1] }),
  { d: d2, m: 1, nd: 'fwd.example.net' },
  { d: d3, m: 1, mf: `<b@${d3}>`, rt: ['<c@example.net>'] },
]);

test('C3: an nd= hop matches the previous rt=, and the next d= equals nd=', async () => {
  assertPass(await verify(await c3('<x@mail.example.org>', 'example.org', 'fwd.example.net')));
});

test('C3 swapped: the nd= hop d= is a subdomain of the previous rt=, which never matches', async () => {
  assertFail(await verify(await c3('<x@example.org>', 'mail.example.org', 'fwd.example.net')),
    'FAIL: DKIM2-Signature i=2 d= does not match the rt= of i=1');
});

test('C4: the hop after nd= has a different d=', async () => {
  assertFail(await verify(await c3('<x@mail.example.org>', 'example.org', 'other.example')),
    'FAIL: DKIM2-Signature i=2 nd= does not match');
});

test('C5: a domain literal never matches', async () => {
  const rep = await verify(await signChain(twoStates, [
    one({ rt: ['<x@[192.0.2.1]>'] }), two({ mf: '<y@[192.0.2.1]>' })]));
  assertFail(rep, 'FAIL: DKIM2-Signature i=2 mf= does not match the rt= of i=1');
  assertFail(rep, 'FAIL: DKIM2-Signature i=2 mf= and d= do not match');
});

test('C6: i=1 mf= and d= do not match', async () => {
  const rep = await verify(await signChain([{ fields: FIELDS, body: BODY }], [one({ mf: '<a@example.net>' })]));
  assertFail(rep, 'FAIL: DKIM2-Signature i=1 mf= and d= do not match');
});

test('a non-null mf= that does not relaxed-match the previous rt= fails', async () => {
  assertFail(await verify(await twoHop({ h: { subject: [{ c: [1, 1] }] } }, { hop2: { d: 'example.net', mf: '<x@example.net>' } })),
    'FAIL: DKIM2-Signature i=2 mf= does not match the rt= of i=1');
});

test('Review: an nd= tag on the top signature, verified inbound, is "unexpected nd= tag"', async () => {
  const rep = await verify(await signChain([{ fields: FIELDS, body: BODY }], [{ d: 'example.com', m: 1, nd: 'example.net' }]));
  assertFail(rep, 'FAIL: DKIM2-Signature i=1 unexpected nd= tag');
});

test('nd= together with mf= or rt= is "tag=mf was unexpected"', async () => {
  const msg = await signChain([{ fields: FIELDS, body: BODY }], [{ d: 'example.com', m: 1, nd: 'example.net', extra: `; mf=${b64text('<a@example.com>')}` }]);
  assertPerm(await verify(msg), 'PERMERROR: DKIM2-Signature i=1 tag=mf was unexpected');
});

// --- A: From is Authentic (C5) ---------------------------------------------

const oneHopFrom = (from, hop = {}) => signChain([{ fields: [['From', from], ['Subject', 'hi']], body: BODY }], [one(hop)]);
const NOT_AUTHENTIC_1 = 'FAIL: DKIM2-Signature i=1 matching From is not authentic';

test('A1: From "A <a@example.com>" with d=example.com passes', async () => {
  assertPass(await verify(await oneHopFrom('A <a@example.com>')));
});

test('A1: the same From with d=example.net is not authentic', async () => {
  assertFail(await verify(await oneHopFrom('A <a@example.com>', { d: 'example.net', mf: '<a@example.net>' })), NOT_AUTHENTIC_1);
});

test('A1: From a@sub.example.com with d=example.com passes', async () => {
  assertPass(await verify(await oneHopFrom('a@sub.example.com')));
});

// The last but one: display text with no angle brackets is not one mailbox
// (final review T3); all five implementations agree. -09 §14.8 (contract
// E3.1) names a list and a domain literal with strings of their own.
for (const [from, want] of [
  ['a@example.com, b@example.com', 'FAIL: DKIM2-Signature i=1 From has more than one address'],
  ['a@[192.0.2.1]', 'FAIL: DKIM2-Signature i=1 From uses a domain literal'],
  ['group: a@example.com;', NOT_AUTHENTIC_1], ['A a@example.com', NOT_AUTHENTIC_1], ['not an address', NOT_AUTHENTIC_1],
]) {
  test(`A1: From "${from}" is not authentic`, async () => {
    assertFail(await verify(await oneHopFrom(from)), want);
  });
}

// 2048 octets is the longest From value read (every implementation); the
// line breaks of folding and the white space round it are not counted.
const longFrom = n => `"${'a'.repeat(n - 18)}" <a@example.com>`;
test('A1: a From of 2048 octets passes, folded too', async () => {
  assertPass(await verify(await oneHopFrom(longFrom(2048))));
  assertPass(await verify(await oneHopFrom(longFrom(2048).replace(' <', '\r\n <'))));
});
test('A1: a From of 2049 octets is not authentic, list or not', async () => {
  assertFail(await verify(await oneHopFrom(longFrom(2049))), NOT_AUTHENTIC_1);
  assertFail(await verify(await oneHopFrom(longFrom(2040) + ', b@y.com')), NOT_AUTHENTIC_1);
});

test('A1: two From fields are "more than one address" (-09 E3.1)', async () => {
  const msg = await signChain([{ fields: [['From', 'a@example.com'], ['From', 'b@example.com'], ['Subject', 'hi']], body: BODY }], [one()]);
  assertFail(await verify(msg), 'FAIL: DKIM2-Signature i=1 From has more than one address');
});

test('A1 (Review): a folded From with an RFC 2047 display name and angle-addr passes', async () => {
  assertPass(await verify(await oneHopFrom('=?utf-8?q?Caf=C3=A9?=\r\n <a@example.com>')));
  assertPass(await verify(await oneHopFrom('"Smith, A" (comment) <a@example.com>')));
});

test('A2: a list rewrites From to its own domain at m=2 and signs i=2 as example.org: PASS', async () => {
  const msg = await twoHop({ h: { from: [{ d: ['a@example.com'] }] } }, {
    cur: { fields: [['From', 'list@lists.example.org'], ['Subject', 'hi']] },
  });
  assertPass(await verify(msg));
});

test('A2: a From rewritten to a domain the m=2 signer does not hold is not authentic', async () => {
  const msg = await twoHop({ h: { from: [{ d: ['a@example.com'] }] } }, {
    cur: { fields: [['From', 'x@elsewhere.net'], ['Subject', 'hi']] },
  });
  assertFail(await verify(msg), 'FAIL: DKIM2-Signature i=2 matching From is not authentic');
});

test('A2: the original From is still checked against i=1', async () => {
  const msg = await twoHop({ h: { from: [{ d: ['a@elsewhere.net'] }] } }, {
    prev: { fields: [['From', 'a@elsewhere.net'], ['Subject', 'hi']] },
    cur: { fields: [['From', 'list@lists.example.org'], ['Subject', 'hi']] },
  });
  assertFail(await verify(msg), NOT_AUTHENTIC_1);
});

// Ruling 19: i=1 is checked against the From at state m(i=1). An author's
// From in an unsigned ingress m=1, rewritten by the list in m=2 before it
// signed i=1 over m=2, was never covered by a signature.
test('Ruling 19: a From replaced before the first signature is not checked', async () => {
  const msg = await signChain([
    { fields: [['From', 'a@elsewhere.net'], ['Subject', 'hi']], body: BODY },
    { fields: [['From', 'list@lists.example.org'], ['Subject', 'hi']], body: BODY, recipe: { h: { from: [{ d: ['a@elsewhere.net'] }] } } },
  ], [two({ m: 2 })]);
  assertPass(await verify(msg));
});

test('Ruling 19: the From at state m(i=1) is checked against i=1', async () => {
  const msg = await signChain([
    { fields: [['From', 'a@example.com'], ['Subject', 'hi']], body: BODY },
    { fields: [['From', 'a@example.com'], ['Subject', '[list] hi']], body: BODY, recipe: { h: { subject: [{ d: ['hi'] }] } } },
  ], [two({ m: 2 })]);
  assertFail(await verify(msg), NOT_AUTHENTIC_1);
});

test('A4: From u@bücher.example (UTF-8) with d=xn--bcher-kva.example passes', async () => {
  const msg = await oneHopFrom('u@bücher.example', { d: 'xn--bcher-kva.example', mf: '<u@xn--bcher-kva.example>' });
  assertPass(await verify(msg));
});

// --- T1: timestamps against the current time -------------------------------

test('T1: t two hours ahead passes; two days ahead is from the future', async () => {
  const msg = await signChain([{ fields: FIELDS, body: BODY }], [one()]);
  assertPass(await verify(msg, { now: T - 7200 }));
  assertFail(await verify(msg, { now: T - 172800 }), 'FAIL: DKIM2-Signature i=1 signature is from the future');
});

test('T1: a signature more than 14 days old is expired (FAIL, not a warning)', async () => {
  const msg = await signChain([{ fields: FIELDS, body: BODY }], [one()]);
  assertPass(await verify(msg, { now: T + 1209600 }));
  const rep = await verify(msg, { now: T + 1209601 });
  assertFail(rep, 'FAIL: DKIM2-Signature i=1 signature expired');
  // the signature itself still verified, and the report says so
  const sig = rep.levels.find((l) => l.kind === 'signature' && l.i === 1);
  assert.equal(sig.items[0].result, 'pass');
});

test('T1: with no clock given, the current time is used', async () => {
  const msg = await signChain([{ fields: FIELDS, body: BODY }], [one()]);
  const rep = await verifyMessage(msg, { fetchKey });
  assertFail(rep, 'FAIL: DKIM2-Signature i=1 signature expired');
});

// --- C6: error strings ------------------------------------------------------

test('no DKIM2 header fields at all: none, with no error string', async () => {
  const rep = await verify('From: a@example.com\r\n\r\nhi\r\n');
  assert.equal(rep.overall, 'none');
  assert.doesNotMatch(rep.summary, /PERMERROR|FAIL|TEMPERROR/);
});

test('Message-Instance fields but no signature: "is not signed"', async () => {
  assertPerm(await verify('Message-Instance: m=1; h=sha256:AAAA:AAAA\r\nFrom: a@example.com\r\n\r\nhi\r\n'),
    'PERMERROR: Message-Instance m=1 is not signed');
});

test('a duplicate hash algorithm is PERMERROR', async () => {
  const msg = await signChain([{ fields: FIELDS, body: BODY, h: (hh, bh) => `sha256:${hh}:${bh},sha256:${hh}:${bh}` }], [one()]);
  assertPerm(await verify(msg), 'PERMERROR: Message-Instance m=1 has a duplicate hash algorithm');
});

test('a header and a body hash mismatch name the algorithm', async () => {
  const msg = await signChain([{ fields: FIELDS, body: BODY }], [one()]);
  const text = new TextDecoder().decode(msg);
  let rep = await verify(text.replace('Subject: hi', 'Subject: ho'));
  assert.equal(rep.overall, 'fail', rep.summary);
  assert.match(rep.summary, /FAIL: Message-Instance m=1 header hash sha256 mismatch/);
  rep = await verify(text.replace(/hello\r\n$/, 'hullo\r\n'));
  assert.match(rep.summary, /FAIL: Message-Instance m=1 body hash sha256 mismatch/);
});

test('a broken signature: "selector <s1> incorrect signature"', async () => {
  const text = new TextDecoder().decode(await signChain([{ fields: FIELDS, body: BODY }], [one()]));
  const broken = text.replace(/(s=sel:ed25519-sha256:)(.)/, (_m, pre, c) => pre + (c === 'A' ? 'B' : 'A'));
  const rep = await verify(broken);
  assert.equal(rep.overall, 'fail');
  assert.match(rep.summary, /FAIL: DKIM2-Signature i=1 selector sel incorrect signature/);
});

test('one of two signatures fails: -08 names the one that failed', async () => {
  // a second Selector for the same key, carrying a corrupted value
  const msg = await signChain([{ fields: FIELDS, body: BODY }], [one({ sets: [{ sel: 'sel' }, { sel: 'sel2', bad: true }] })]);
  const rep = await verify(msg, { fetchKey: async (s, d) => fetchKey('sel', d) });
  assert.equal(rep.overall, 'fail');
  assert.equal(rep.summary, 'FAIL: DKIM2-Signature i=1 selector sel2 incorrect signature');
});

test('an absent key: "public key <s1> does not exist"', async () => {
  const msg = await signChain([{ fields: FIELDS, body: BODY }], [one()]);
  assertPerm(await verify(msg, { fetchKey: async () => { throw new Error('key-notfound'); } }),
    'PERMERROR: DKIM2-Signature i=1 public key sel does not exist');
});

test('a DNS failure: "TEMPERROR: ... public key <s1> could not be fetched"', async () => {
  const msg = await signChain([{ fields: FIELDS, body: BODY }], [one()]);
  const rep = await verify(msg, { fetchKey: async () => { throw new Error('key-temperror'); } });
  assert.equal(rep.overall, 'temperror');
  assert.match(rep.summary, /TEMPERROR: DKIM2-Signature i=1 public key sel could not be fetched/);
});

test('a duplicate tag is a syntax error', async () => {
  const msg = await signChain([{ fields: FIELDS, body: BODY }], [one({ extra: '; n=x; n=y' })]);
  assertPerm(await verify(msg), 'PERMERROR: DKIM2-Signature i=1 syntax error');
});

test('an mf= without angle brackets is a syntax error', async () => {
  const msg = await signChain([{ fields: FIELDS, body: BODY }], [one({ mf: 'a@example.com' })]);
  assertPerm(await verify(msg), 'PERMERROR: DKIM2-Signature i=1 syntax error');
});

test('a missing required tag: "tag=<y> missing"', async () => {
  const text = new TextDecoder().decode(await signChain([{ fields: FIELDS, body: BODY }], [one()]));
  assertPerm(await verify(text.replace(/; rt=[^;]+/, '')), 'PERMERROR: DKIM2-Signature i=1 tag=rt missing');
});

// --- C9: the primary error is the first in -08 §14 section order ------------

// msg with every `from` replaced by `to` (binary strings), after signing.
const edit = (msg, from, to) => {
  const text = Buffer.from(msg).toString('latin1');
  assert.ok(text.includes(from), `no ${from}`);
  return new Uint8Array(Buffer.from(text.split(from).join(to), 'latin1'));
};
function assertPrimary(rep, overall, text) {
  assert.equal(rep.errors[0], text, rep.summary);
  assert.equal(rep.overall, overall, rep.summary);
}

test('C9: a From changed after signing is the header hash FAIL (§14.7 before §14.8)', async () => {
  const msg = edit(await oneHopFrom('A <a@example.com>'), 'From: A <a@example.com>', 'From: a@evil.example');
  assertPrimary(await verify(msg), 'fail', 'FAIL: Message-Instance m=1 header hash sha256 mismatch');
});

test('C9: expired before custody (§14.3 before §14.4)', async () => {
  const msg = await oneHopFrom('a@example.com', { mf: '<a@example.net>', t: T - 15 * 86400 });
  assertPrimary(await verify(msg), 'fail', 'FAIL: DKIM2-Signature i=1 signature expired');
});

test('C9: expired before an unexpected top nd= (§14.3 before §14.4)', async () => {
  const msg = await oneHopFrom('a@example.com', { nd: 'fwd.example.net', t: T - 15 * 86400 });
  assertPrimary(await verify(msg), 'fail', 'FAIL: DKIM2-Signature i=1 signature expired');
});

test('C9: custody before a bad signature (§14.4 before §14.6)', async () => {
  const msg = await oneHopFrom('a@example.com', { mf: '<a@example.net>', sets: [{ sel: 'sel', bad: true }] });
  assertPrimary(await verify(msg), 'fail', 'FAIL: DKIM2-Signature i=1 mf= and d= do not match');
});

test('C9: a header hash before a bad signature (§14.7 before §14.6), and no signature verified', async () => {
  const msg = edit(await oneHopFrom('a@example.com', { sets: [{ sel: 'sel', bad: true }] }), 'Subject: hi', 'Subject: ho');
  const rep = await verify(msg);
  assertPrimary(rep, 'fail', 'FAIL: Message-Instance m=1 header hash sha256 mismatch');
  assert.ok(!rep.errors.some((e) => /incorrect signature/.test(e)), rep.summary);
});

test('C9: no key is used while the walk fails (§14.7 before §14.5)', async () => {
  let lookups = 0;
  const msg = edit(await oneHopFrom('a@example.com'), 'Subject: hi', 'Subject: ho');
  const rep = await verify(msg, { fetchKey: async () => { lookups++; throw new Error('key-notfound'); } });
  assertPrimary(rep, 'fail', 'FAIL: Message-Instance m=1 header hash sha256 mismatch');
  assert.equal(lookups, 0);
});

test('C9: a Message-Instance with no m= is structure, before a signature given twice', async () => {
  const msg = await oneHopFrom('a@example.com');
  const text = Buffer.from(msg).toString('latin1');
  const sig = /^DKIM2-Signature:.*\r\n(?:[ \t].*\r\n)*/im.exec(text)[0];
  const rep = await verify(new Uint8Array(Buffer.from(
    'Message-Instance: h=sha256:AAAA:AAAA\r\n' + sig + text, 'latin1')));
  assertPrimary(rep, 'permerror', 'PERMERROR: Message-Instance m= tag=m missing');
});

test('C9 step a: more than 32 fields, Message-Instance counted first, unusable ones too', async () => {
  const text = Buffer.from(await oneHopFrom('a@example.com')).toString('latin1');
  const junk = (name, n) => `${name}: x\r\n`.repeat(n);
  const rep = await verify(new Uint8Array(Buffer.from(junk('Message-Instance', 33) + junk('DKIM2-Signature', 33) + text, 'latin1')));
  assertPrimary(rep, 'permerror', 'PERMERROR: more than 32 Message-Instance fields');
  const rep2 = await verify(new Uint8Array(Buffer.from(junk('DKIM2-Signature', 32) + text, 'latin1')));
  assertPrimary(rep2, 'permerror', 'PERMERROR: more than 32 DKIM2-Signature fields');
});

test('C9 step g: an instance covered by a lower signature\'s m= is signed', async () => {
  // i=1 m=1, i=2 m=2, i=3 m=1: m=2 is signed by i=2, though the top signs m=1.
  const msg = await signChain([{ fields: FIELDS, body: BODY }, { fields: FIELDS, body: BODY }],
    [one(), { d: 'example.com', m: 2, mf: '<a@example.com>', rt: ['<b@example.com>'] },
      { d: 'example.com', m: 1, mf: '<a@example.com>', rt: ['<b@example.com>'] }]);
  const rep = await verify(msg);
  assert.ok(!rep.errors.some((e) => /is not signed/.test(e)), rep.summary);
  assert.equal(rep.levels.filter((l) => l.kind === 'signature').length, 3);
});

test('C9: within §14.4, S against the one below it before its own mf= and d=', async () => {
  const msg = await signChain([{ fields: FIELDS, body: BODY }],
    [one(), { d: 'example.org', m: 1, mf: '<y@[192.0.2.1]>', rt: ['<b@example.net>'] }]);
  assertPrimary(await verify(msg), 'fail', 'FAIL: DKIM2-Signature i=2 mf= does not match the rt= of i=1');
});
