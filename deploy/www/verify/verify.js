// DKIM2 verification orchestrator per draft-ietf-dkim-dkim2-spec-11 §13/§14. Built from spec.
import { parseMessage, collectLevels, parseTagList, parseHashSets, MAX_CHAIN_LENGTH, MAX_FIELD_LENGTH, MAX_RECIPIENTS, BASE64, trimWsp } from './parse.js';
import { canonBody, canonHeaderHash, isUnsignedHeader, signingInput } from './canon.js';
import { sha256Bytes, sha256B64, verifyRsa, verifyEd25519, verifyP384, HASH_ALGS, hashB64 } from './crypto.js';
import { fetchKey as dohFetchKey, fetchPolicy as dohFetchPolicy, evaluatePolicy, keyName, DEFINITIVE_KEY_ERRORS } from './doh.js';
import { decodeRecipe, recipeErrorText, bodyToLines, linesToBody, applyRecipe, applyHeaderRecipe, validateBodyRecipe, validateRecipeSteps } from './recipes.js';
import { b64ToBytes, b64ToString, bytesToBinary, binaryToBytes, textToBinary } from './b64.js';
import { planChain } from './plan.js';
import { domainOf, toALabel, relaxedMatch } from './domain.js';

const SIG_MI_NAMES = new Set(['message-instance', 'dkim2-signature']);

// The domain of an address (a decoded mf=/rt= path) as A-labels (§18), or
// a domain literal as it is; '' when there is none or it cannot be mapped.
// Either way relaxedMatch() treats the literal and '' as matching nothing.
function addrDomain(addr) {
  const { domain, literal } = domainOf(addr);
  return literal ? domain : (toALabel(domain) || '');
}

// A d= value, compared as A-labels.
function sigDomain(sig) {
  return toALabel((sig.map.d || '').toLowerCase()) || '';
}

// A decoded mf=/rt= value (§10.5/§10.6): a base64string (§2.14) whose
// decoded path carries its angle brackets; null when it is not.
function decodePath(v) {
  if (!BASE64.test(v)) return null;
  let path;
  try { path = b64ToString(v); } catch (e) { return null; }
  return /^<[^]*>$/.test(path) ? path : null;
}

// Signed header fields (for the §6.2 header hash) at a given message state.
function signedFields(fields) {
  return fields.filter((f) => !isUnsignedHeader(f.name) && !SIG_MI_NAMES.has(f.name.toLowerCase()));
}

// Parse the RAW s= value (FWS intact) into [{selector, alg, sig, group}] in
// s= order, once per signature, or null on a §10.9 syntax error. -08: s= is
// sig-any = sig-all *("|" sig-all), sig-all = sig-set *("," sig-set);
// group is the index of the item's "|" group, and an empty member (a
// leading, trailing or doubled "|" or ",") is an error. Each item is
// exactly three parts on ":"; FWS around "|", "," and the colons is
// trimmed and FWS inside the signature value removed, but none may sit
// inside the selector ([A-Za-z0-9_-]+ labels joined by ".") or the
// algorithm ([A-Za-z0-9_-]+): "rsa- sha256" is an error, never normalised
// to rsa-sha256. The algorithm name is kept byte-for-byte: tag values are
// case significant (§8), so "RSA-SHA256" is an unknown algorithm, not
// rsa-sha256.
const SELECTOR = /^[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)*$/;
const SIG_NAME = /^[A-Za-z0-9_-]+$/;
function parseSigSets(sValue) {
  const out = [];
  const groups = sValue.split('|');
  for (let g = 0; g < groups.length; g++) {
    for (const set of groups[g].split(',')) {
      const parts = set.split(':');
      if (parts.length !== 3) return null;
      const selector = trimWsp(parts[0]);
      const alg = trimWsp(parts[1]);
      if (!SELECTOR.test(selector) || !SIG_NAME.test(alg)) return null;
      out.push({ selector, alg, sig: parts[2].replace(/[ \t\r\n]+/g, ''), group: g });
    }
  }
  return out;
}

// §3.2-§3.4: the implemented signature algorithms, exactly as written
// (§10.9), each with the key type (k=) it needs. -08's mldsa44 is not among
// them (contract D8: no library in most of our languages, the browser
// included), nor is the old mldsa44-ed25519-sha512: an item naming either
// is "algorithm unknown".
const KEY_TYPE = { 'rsa-sha256': 'rsa', 'ed25519-sha256': 'ed25519', 'nistp384-sha384': 'nistp384' };
const SUPPORTED_ALGS = new Set(Object.keys(KEY_TYPE));
// The most items an s= may hold: a local limit (contract D3), since every
// one can cost a DNS lookup and a verification.
const MAX_SIGNATURES = 8;

// The raw value of a parsed tag (parseTagList strips ALL whitespace from
// .value; some rules need to see internal WSP), trimmed of surrounding WSP.
function rawTagValue(tag) {
  return trimWsp(tag.raw.slice(tag.raw.indexOf('=') + 1));
}

// §10.9 duplicate/limit rules for one DKIM2-Signature s= tag: a Selector
// MUST NOT appear more than once anywhere in s=, whatever the groups,
// compared case-insensitively (a Selector is a Domain, §3.7). -08 allows any
// number of signatures with one algorithm, each with its own Selector; the
// local limit is MAX_SIGNATURES items in all (contract D3), checked after
// the duplicates. items is the parsed LIST of {selector} sig-sets (never a
// deduplicated map — a second occurrence must stay visible).
export function checkSignatureDuplicates(items, i) {
  const errors = [];
  const selectors = items.map((it) => (it.selector || '').toLowerCase());
  if (new Set(selectors).size !== selectors.length) {
    errors.push(`PERMERROR: DKIM2-Signature i=${i} has a duplicate selector`);
  }
  if (items.length > MAX_SIGNATURES) {
    errors.push(`PERMERROR: DKIM2-Signature i=${i} has more than ${MAX_SIGNATURES} signatures`);
  }
  return errors;
}

// Precedence for one signature's own state in the report: fail > permerror >
// temperror > pass. The overall result is the primary error's state (C9).
const RANK = { pass: 0, temperror: 1, permerror: 2, fail: 3 };
// §14.3: a signature more than 14 days old, or more than one day ahead.
const MAX_AGE = 14 * 86400;
const MAX_AHEAD = 86400;

// Message content is a binary string (one code unit per byte); for the
// report, show it as text: UTF-8 where it is, U+FFFD where it is not.
const displayDecoder = new TextDecoder();
function displayText(bin) {
  return displayDecoder.decode(binaryToBytes(bin));
}

// §11, §14.8 (-09 contract E3.1 steps 1-2): what the From fields of one
// message state hold. 'many' for more than one From field, or a value with
// a "," outside quoted strings and comments (a list of addresses, or a
// group holding more than one); 'none' for no From field, a value over
// MAX_FROM_LENGTH, a group without a ",", or a value that is not one
// mailbox with an "@"; 'literal' for a
// mailbox at a domain literal; else { domain }, the mailbox's domain as an
// A-label, lowercased, with no trailing dot (domainOf, toALabel). Lenient
// otherwise: "Name <a@b>" or "a@b", with comments and quoted strings (which
// may hold any of , < : ; @) set aside first, and the text of a domain
// literal when looking for a list or a group.
const MAX_FROM_LENGTH = 2048;

function fromMailbox(values) {
  if (values.length > 1) return 'many';
  if (values.length === 0) return 'none';
  // Octets (values are binary strings), without the line breaks of folding
  // or the white space around the value. Every implementation has this limit.
  if (trimWsp(values[0].replace(/[\r\n]/g, '')).length > MAX_FROM_LENGTH) return 'none';
  let s = displayText(values[0]).replace(/"(?:[^"\\]|\\[^])*"/g, '""');
  for (let prev = ''; prev !== s;) { prev = s; s = s.replace(/\((?:[^()\\]|\\[^])*\)/g, ' '); }
  // A domain literal may hold ":" (IPv6) without being a group.
  const bare = s.replace(/\[[^[\]\\]*\]/g, '[]');
  if (bare.includes(',')) return 'many';
  if (/[:;]/.test(bare)) return 'none';
  const angle = /^[^<>]*<([^<>]*)>\s*$/.exec(s);
  const spec = (angle ? angle[1] : s).trim();
  if (!/^[^\s@<>]+@[^\s@<>]+$/.test(spec)) return 'none';
  const { domain, literal } = domainOf(spec);
  if (literal) return 'literal';
  const a = toALabel(domain);
  return a ? { domain: a } : 'none';
}

// §14.8 (-09 contract E3.1) for one (signature i, From values) pair,
// without DNS: { text } for the FAIL that is the pair's result; null when
// the From is Authentic by the downward match (From domain relaxed-matches
// d=, From domain Parameter1); or { policy: dom } when only the upward
// match holds (d= is below the From domain), so the From domain's Domain
// Policy Record decides (policyError).
function fromCheck(values, d, i) {
  const who = `FAIL: DKIM2-Signature i=${i}`;
  const mb = fromMailbox(values);
  if (mb === 'many') return { text: `${who} From has more than one address` };
  if (mb === 'none') return { text: `${who} matching From is not authentic` };
  if (mb === 'literal') return { text: `${who} From uses a domain literal` };
  if (relaxedMatch(mb.domain, d)) return null;
  if (!relaxedMatch(d, mb.domain)) return { text: `${who} matching From is not authentic` };
  return { policy: mb.domain };
}

// §14.8 (-09 contract E3.1 step 5): the error a Domain Policy Record
// outcome ('open', 'strict', 'multiple', 'temperror') gives the pair of
// signature i and the From domain dom, or null for 'open'.
function policyError(outcome, i, dom) {
  const who = `DKIM2-Signature i=${i}`;
  if (outcome === 'strict') return `FAIL: ${who} From ${dom} forbids subdomain signing`;
  if (outcome === 'multiple') return `PERMERROR: ${who} multiple records for ${dom} policy`;
  if (outcome === 'temperror') return `TEMPERROR: ${who} policy for ${dom} unavailable`;
  return null;
}

// §11 / §14.8 (contract C5 as corrected by Ruling 19): the (signature, From)
// pairs to check, each with its fromCheck() result: a Map from i to that
// result, for the pairs that are not Authentic without DNS. The From in
// effect when each signature was made is checked: i=1 against the From of
// state m(i=1), and each i >= 2 against the From of state m(i) when some
// instance k with m(i-1) < k <= m(i) has a header Recipe that replaces
// From. A From replaced before any signature covered it is never checked.
// A state the Recipes could not reach is not checked here: that is already
// an error of its own.
function fromChecks(chain, instances, signatures, sigNums, maxM) {
  const out = new Map();
  const changesFrom = new Set();
  for (let k = 2; k <= maxM; k++) {
    let rec;
    try { rec = decodeRecipe(instances[k].map.r); } catch (e) { continue; }
    if (rec.h && Object.keys(rec.h).some((n) => n.toLowerCase() === 'from')) changesFrom.add(k);
  }
  let prevM = null;
  for (const i of sigNums) {
    const m = parseInt(signatures[i].map.m, 10);
    let due = i === 1;
    if (!due && prevM !== null) {
      for (const k of changesFrom) if (k > prevM && k <= m) due = true;
    }
    prevM = m;
    if (!due || !chain.has(m)) continue;
    const res = fromCheck(chain.headerValues(m, 'from'), sigDomain(signatures[i]), i);
    if (res) out.set(i, res);
  }
  return out;
}

// §11.2: the instances from m=2 up whose Recipe has a Body Recipe that is
// not the Null Recipe and no header Recipe for From, ascending. Every
// Recipe has already been decoded once without error.
function bodyChangedFromKept(instances, maxM) {
  const out = [];
  for (let k = 2; k <= maxM; k++) {
    if (!('r' in instances[k].map)) continue;
    const rec = decodeRecipe(instances[k].map.r);
    if (!('b' in rec) || rec.b === null) continue;
    if (rec.h && Object.keys(rec.h).some((n) => n.toLowerCase() === 'from')) continue;
    out.push(k);
  }
  return out;
}

// All (unfolded, WSP-trimmed) values of a header field name, in document order.
function headerValues(fields, name) {
  const n = name.toLowerCase();
  return fields.filter((f) => f.name.toLowerCase() === n).map((f) => f.value.trim());
}

// A short human-readable summary of a decoded Recipe (§5), e.g.
// "headers: subject; body: 1 step" — mirrors the /validate/ r= tag display.
function recipeSummary(rec) {
  const parts = [];
  if (rec.h) parts.push('headers: ' + Object.keys(rec.h).sort().join(', '));
  if (rec.b === null) parts.push('body: null (not recoverable)');
  else if (Array.isArray(rec.b)) parts.push('body: ' + rec.b.length + ' step' + (rec.b.length === 1 ? '' : 's'));
  return parts.length ? parts.join('; ') : 'none';
}

// Return the name of the first tag that appears more than once in a parsed
// tag list, or null. Tag names are compared as written (-08 §8, D10).
function duplicateTag(tags) {
  const seen = new Set();
  for (const t of tags) {
    if (seen.has(t.tag)) return t.tag;
    seen.add(t.tag);
  }
  return null;
}

// verifyMessage(raw, opts) — verify a DKIM2 message and return a structured
// report.
//
// Prior to spec-06, a receiving MTA's Received-SPF header (Fastmail adds one)
// was covered by the Message-Instance header hash and could break
// verification; this used to retry once with it stripped. spec-06 §4
// excludes Received-SPF from the hash via the "Received-*" prefix rule, so
// stripping it can no longer change any hash or verdict -- the retry was
// provably a no-op. Removed rather than kept as a "safety net": it was
// hardcoded to the literal name Received-SPF, not a general mechanism, so it
// covered nothing else anyway. Mirrored removal in
// Mail::DKIM2::Validate::report().
// raw: the message as a Uint8Array (exact octets -- what a file or an SMTP
// stream gives) or a string (pasted text, taken as UTF-8). Either way the
// verifier works on octets: the header fields as binary strings, one code
// unit per byte (see b64.js), and the body as the octets themselves.
// opts.acceptLocalPass: the domains whose Null Recipes this receiver accepts
// (§13.1); one set by any other domain is a PERMERROR (§14.2).
// opts.acceptAnyLocalPass: true accepts a Null Recipe from every domain, for
// a report tool that has no policy of its own.
export async function verifyMessage(raw, opts = {}) {
  let octets;
  if (raw instanceof Uint8Array) octets = raw;
  else if (ArrayBuffer.isView(raw)) octets = new Uint8Array(raw.buffer, raw.byteOffset, raw.byteLength);
  else if (raw instanceof ArrayBuffer) octets = new Uint8Array(raw);
  else octets = binaryToBytes(textToBinary(String(raw)));
  return verifyOnce(octets, opts);
}

async function verifyOnce(raw, opts = {}) {
  const now = opts.now || Math.floor(Date.now() / 1000);
  const { headers, body, lines, malformedHeader } = parseMessage(raw);
  const fields = collectLevels(headers);
  const { instances, signatures } = fields;

  // §14.2 (-09 contract E1): no DKIM2 header fields at all is NONE, and
  // nothing else is. Not an error: there is nothing to verify.
  if (!fields.miFields.length && !fields.sigFields.length) {
    return { overall: 'none', fullyVerified: false, summary: 'No DKIM2 header fields found', errors: [], levels: [] };
  }

  // A line in the header section that is not a field is in no header hash,
  // so no result about this message can stand: PERMERROR, before every
  // other check, the chain's structure included (CVE-2026-129847; as
  // Mail::DKIM2's Verifier _structure_error).
  if (malformedHeader) return failed(['PERMERROR: malformed header field'], []);

  // Local policy (MAX_FIELD_LENGTH): any header field longer than this,
  // whatever its name, is refused next, before the chain's structure and
  // any key lookup. The headers are binary strings (one code unit per
  // octet) and raw ends with the CRLF that ends the field, which does not
  // count.
  if (headers.some((f) => f.raw.length - 2 > MAX_FIELD_LENGTH)) {
    return failed(['PERMERROR: header field too long'], []);
  }

  const miNums = Object.keys(instances).map(Number).sort((a, b) => a - b);
  const sigNums = Object.keys(signatures).map(Number).sort((a, b) => a - b);

  // Contract C9: the checks run in §14 order, the Message-Instances
  // (walk included) before the signatures, and the first error found is the
  // PRIMARY one: its state is the result. Later errors may be listed after
  // it, but no key is used unless the Message-Instances, walk included,
  // have all passed.

  // --- §14.2 structure: the field names and their m=/i= numbers --------
  const structural = structureError(fields, miNums, sigNums);
  if (structural) return failed([displayText(structural)], []);
  const maxM = miNums[miNums.length - 1];
  const maxI = sigNums[sigNums.length - 1];

  // Each DKIM2-Signature's own content (§14.2), worked out now but
  // reported where C9 ranks it, after the walk: only a signature that
  // passes has its keys looked up (an s= of thousands of Selectors is
  // rejected before any lookup).
  const sigContent = {};
  for (const i of sigNums) sigContent[i] = signatureContentError(signatures[i], i);

  // Start every public-key lookup now, so they overlap each other and the
  // hashing below. No key is used until the Message-Instances have passed.
  const fetchKey = opts.fetchKey || prefetchKeys(signatures, sigNums.filter((i) => !sigContent[i]),
    { fetch: opts.dohFetch, dohUrl: opts.dohUrl });

  // --- §14.2 Message-Instance content, by ascending m= -------------------
  const miLevels = {};
  const hashSets = {};
  const miErrors = [];
  // Every m with a Null Recipe, ascending. Some signature covers each one
  // (structureError), so none of them leaves the message a pass (§14.1).
  const nulls = [];
  for (const m of miNums) {
    const mi = instances[m];
    const level = miLevels[m] = {
      kind: 'instance', m,
      tags: mi.tags.map((t) => ({ tag: t.tag, value: t.value })),
      header_hash: 'not-checked', body_hash: 'not-checked',
      header_recipes: [], undo: m === 1 ? 'n/a' : 'not-checked',
      result: 'not-checked', detail: '',
    };
    const { sets, error, recipe, nullRecipe } = instanceContent(mi, m);
    hashSets[m] = sets;
    if (nullRecipe) nulls.push(m);
    if (error) {
      level.result = 'permerror';
      level.detail = error;
      miErrors.push(error);
      // A Recipe that cannot be undone: the state below it cannot be
      // recreated either.
      if (recipe && m >= 2) {
        level.undo = 'failed';
        const below = miLevels[m - 1];
        if (below.result === 'not-checked') Object.assign(below, { undo: 'failed', detail: error });
      }
    }
  }
  const sigLevels = {};
  for (const i of sigNums) sigLevels[i] = signatureLevel(signatures[i], i);
  const levelList = () => [
    ...miNums.slice().reverse().map((m) => miLevels[m]),
    ...sigNums.slice().reverse().map((i) => sigLevels[i]),
  ];
  if (miErrors.length) return failed(miErrors, explain(levelList(), 'not checked: a Message-Instance is malformed'));

  // --- the chain of message states, one per instance (top-down) ----------
  // The planned walk (plan.js) works out every instance's hash input from
  // the current message without rebuilding any of them; the undo walk
  // (undoChain below) literally rebuilds each previous message and is kept
  // as the reference (opts.undoWalk). Both give the same answers.
  const chain = (!opts.undoWalk && planChain(headers, body, instances, maxM, lines))
    || undoChain(headers, body, instances, maxM);
  const { undoBroken, undoBrokenReason } = chain;

  // --- §14.7 the chain walk, top down ------------------------------------
  // A lower instance is rebuilt from the one above it, so the highest one
  // that fails is primary. Within one instance: its hash-sets combined as
  // -08 §14.7 says (contract D4), each set's header hash before its body
  // hash; then its Recipe applied to the message (a "c" range past the
  // end), which only the walk can find. Below a Null Recipe there is no
  // body to hash: the header hashes alone are checked (§13.1).
  const walkErrors = [];
  for (let m = maxM; m >= 1; m--) {
    const mi = instances[m];
    const level = miLevels[m];
    if (!chain.has(m)) {
      // No reconstructed state: the Recipe at m=undoBroken could not be
      // applied (the error is that instance's).
      level.undo = undoBroken === m + 1 ? 'failed' : 'not-checked';
      level.detail = `PERMERROR: Message-Instance m=${undoBroken} ${undoBrokenReason}`;
      continue;
    }
    level.result = 'pass';
    let err;
    try {
      err = await checkHashes(chain, m, hashSets[m], level, chain.noBody(m));
    } catch (e) {
      err = `PERMERROR: Message-Instance m=${m} hash computation error`;
    }
    // This instance's Recipe against the message, after its own hashes.
    let applyErr = null;
    if (m >= 2) {
      if (undoBroken === m) {
        level.undo = 'failed';
        applyErr = `PERMERROR: Message-Instance m=${m} ${undoBrokenReason}`;
      } else {
        level.undo = nulls.includes(m) ? 'unrecoverable' : 'clean';
      }
    } else if ('r' in mi.map) {
      // §12.1: the bottom instance MAY carry Recipes too ("if it is wished
      // to record any changes made to a message as it enters the DKIM2
      // ecosystem"); there is no earlier state to undo to, so dry-run it
      // against the m=1 state (a null "b" is left alone).
      try {
        chain.checkBottom(decodeRecipe(mi.map.r));
      } catch (e) {
        applyErr = `PERMERROR: Message-Instance m=1 ${recipeErrorText(e)}`;
      }
    }
    for (const text of [err, applyErr]) {
      if (!text) continue;
      walkErrors.push(text);
      if (level.result === 'pass') { level.result = stateOf(text); level.detail = text; }
    }
    recipeBreakdown(mi, m, chain, level);
  }
  // A walk that fails is the primary error whatever is wrong with the
  // signatures: none of them is verified, and no key is used.
  const walkOk = !walkErrors.length;

  // --- §14.2 DKIM2-Signature content, by ascending i= --------------------
  const sigErrors = [];
  for (const i of sigNums) {
    const text = sigContent[i];
    if (text) {
      Object.assign(sigLevels[i], { result: 'permerror', detail: text, errors: [text] });
      sigErrors.push(text);
    }
  }
  if (sigErrors.length) {
    return failed([...walkErrors, ...sigErrors], explain(levelList(), 'not checked: a DKIM2-Signature is malformed'));
  }

  // --- §14.3–§14.6, §14.8 signature checks -------------------------------
  const froms = fromChecks(chain, instances, signatures, sigNums, maxM);
  for (let i = maxI; i >= 1; i--) {
    const sig = signatures[i];
    const level = sigLevels[i];
    // Every error found for this signature, each a "STATE: text" string,
    // and the worst state among them.
    const errors = [];
    let state = 'pass';
    const fail = (st, text) => {
      errors.push(text);
      if (RANK[st] > RANK[state]) state = st;
    };

    // §14.4 Chain of Custody (d=/mf=, and this signature against the one
    // below it), plus the top-hop envelope exact-match against the actual
    // delivery MAIL FROM / RCPT TO. A failure here stops this signature
    // short of the key lookup and the crypto (it outranks them, C9).
    const custody = custodyErrors(signatures, i, maxI);
    if (!custody.length && i === maxI) custody.push(...envelopeErrors(sig, i, opts));
    let notChecked = false;
    if (custody.length) {
      level.custody = { ok: false, detail: custody.join('; ') };
      for (const text of custody) fail('fail', text);
    } else {
      level.custody = { ok: true, detail: i === 1 ? 'origin' : 'chain intact' };
    }
    // §14.8: recorded here, ranked last (C9): it never stops the crypto.
    // A pair that needs the Domain Policy Record is looked up below, only
    // if nothing else is wrong.
    const from = froms.get(i);
    if (from && from.text) {
      level.from = { ok: false, detail: from.text };
      fail('fail', from.text);
    }
    if (!custody.length) {
      if (!walkOk || !chain.has(level.m)) {
        // The Message-Instances did not verify: nothing here is checked
        // against a key.
        notChecked = true;
      } else {
        // §14.5 and §14.6, one step (contract D3): each item's key, then
        // its signature, then the groups combined.
        const res = await checkCrypto(sig, i, sig.sets, instances, signatures, fetchKey, level);
        if (res.state !== 'pass') fail(res.state, res.text);
      }
    }

    // §14.3 timestamps, against the current time (a pasted message has no
    // delivery time): more than 14 days old, or more than a day ahead, and
    // the message is not Fully Verified. Checked after the crypto so the
    // report still shows whether the signature itself verified.
    // t= is 1*DIGIT (checked above); 10^12 and beyond fit a double.
    if (!opts.skipTimestamp) {
      const t = parseInt(sig.map.t, 10);
      level.timestamp = { ok: true, detail: '' };
      if (now - t > MAX_AGE) {
        level.timestamp = { ok: false, status: 'expired', detail: `t= is ${Math.floor((now - t) / 86400)} days before now` };
        fail('fail', `FAIL: DKIM2-Signature i=${i} signature expired`);
      } else if (t - now > MAX_AHEAD) {
        level.timestamp = { ok: false, status: 'future', detail: `t= is ${Math.floor((t - now) / 3600)} hours after now` };
        fail('fail', `FAIL: DKIM2-Signature i=${i} signature is from the future`);
      }
    }

    level.result = notChecked && state === 'pass' ? 'not-checked' : state;
    level.detail = errors.join('; ')
      || (notChecked ? 'not checked: the Message-Instances do not match the message' : '');
    level.errors = errors;
  }

  // Every distinct error, in contract C9 order: the first is the PRIMARY
  // error, and its state is the result (never the "worst" state).
  const found = [];
  for (const i of sigNums) found.push(...sigLevels[i].errors);
  const errors = [...walkErrors, ...primaryFirst([...new Set(found)])];
  if (errors.length) return failed(errors, levelList());

  // §3.9, §14.8 (contract E3.1 step 5, E3.2): a From that only the
  // upward match makes Authentic (d= below the From domain) is Authentic
  // unless the From domain's Domain Policy Record says otherwise. Looked
  // up only now, when everything else has passed (first error wins), never
  // prefetched; pairs in i order, the first that fails is the result; one
  // lookup per From domain per verification.
  const policyFetch = opts.fetchPolicy
    || ((dom) => dohFetchPolicy(dom, { fetch: opts.dohFetch, dohUrl: opts.dohUrl }));
  const policies = new Map();
  const policyOutcome = async (dom) => {
    if (!policies.has(dom)) {
      let outcome;
      try { outcome = evaluatePolicy((await policyFetch(dom)) || []); } catch (e) { outcome = 'temperror'; }
      policies.set(dom, outcome);
    }
    return policies.get(dom);
  };
  for (const i of sigNums) {
    const from = froms.get(i);
    if (!from || !from.policy) continue;
    const dom = from.policy;
    const text = policyError(await policyOutcome(dom), i, dom);
    const level = sigLevels[i];
    level.from = { ok: !text, detail: text || `Authentic: d= is below ${dom}, and its policy allows that` };
    if (text) {
      Object.assign(level, { result: stateOf(text), detail: text, errors: [text] });
      return failed([text], levelList());
    }
  }

  // §11.2, §14.8: an instance that changes the body and keeps From needs a
  // From that is Authentic for the signature that first covers it. After
  // every other check; signatures by ascending i=, instances by ascending
  // m= within each.
  const kept = bodyChangedFromKept(instances, maxM);
  let below = 1;
  for (const i of sigNums) {
    const top = sigLevels[i].m;
    for (const k of kept) {
      if (k <= below || k > top) continue;
      const res = fromCheck(chain.headerValues(k, 'from'), sigDomain(signatures[i]), i);
      if (!res) continue;
      const unchanged = `PERMERROR: Message-Instance m=${k} From header field is unchanged`;
      let text = unchanged;
      if (res.policy) {
        const outcome = await policyOutcome(res.policy);
        if (outcome === 'open') continue;
        if (outcome === 'temperror') text = policyError(outcome, i, res.policy);
      }
      const level = text === unchanged ? miLevels[k] : sigLevels[i];
      Object.assign(level, { result: stateOf(text), detail: text });
      return failed([text], levelList());
    }
    below = Math.max(below, top);
  }

  // §13.1, §14.1, §14.2: every check passed, and a Null Recipe hides an
  // earlier body. nullRecipes lists each with the domain that set it, the
  // d= of the lowest signature that covers it. All of those domains
  // accepted: localpass, naming the lowest instance. Otherwise PERMERROR,
  // naming the lowest instance whose domain is not accepted
  // (refusedNullRecipe).
  if (nulls.length) {
    const text = (m) => `Message-Instance m=${m} has a null recipe`;
    const nullRecipes = nulls.map((m) => ({ m, domain: signatures[sigNums.find((i) => sigLevels[i].m >= m)].map.d }));
    const accept = new Set((opts.acceptLocalPass || []).map(listedDomain));
    const refused = opts.acceptAnyLocalPass ? [] : nullRecipes.filter((n) => !accept.has(listedDomain(n.domain)));
    for (const m of nulls) Object.assign(miLevels[m], { result: 'localpass', detail: text(m) });
    for (const { m } of refused) Object.assign(miLevels[m], { result: 'permerror', detail: 'PERMERROR: ' + text(m) });
    if (refused.length) {
      return { ...failed(['PERMERROR: ' + text(refused[0].m)], levelList()), nullRecipes, refusedNullRecipe: refused[0] };
    }
    return {
      overall: 'localpass', fullyVerified: false, summary: text(nulls[0]), errors: [],
      nullRecipes, levels: levelList(),
    };
  }

  // fullyVerified is true exactly for a pass (§13).
  return {
    overall: 'pass', fullyVerified: true,
    summary: `i=1..${maxI} verified; Message-Instance m=1..${maxM} intact`,
    errors: [], levels: levelList(),
  };
}

// A domain as the accept-localpass list compares it: exact, with ASCII case
// and one trailing dot ignored; a subdomain or a parent never matches.
function listedDomain(domain) {
  return String(domain).replace(/\.$/, '').replace(/[A-Z]/g, (c) => c.toLowerCase());
}

// The report for a message that did not verify: errors in C9 order (the
// first is the primary error, and its state is the result).
function failed(errors, levels) {
  return { overall: stateOf(errors[0]), fullyVerified: false, summary: errors.join('; '), errors, levels };
}

// levels, each one never checked given why in its detail.
function explain(levels, why) {
  for (const l of levels) if (l.result === 'not-checked' && !l.detail) l.detail = why;
  return levels;
}

// The result state an error string carries (§14.1: "STATE: text").
function stateOf(text) {
  return text.startsWith('FAIL: ') ? 'fail' : text.startsWith('TEMPERROR: ') ? 'temperror' : 'permerror';
}

// §14.2 structure (contract C9 steps a..h): what the field names and their
// m=/i= numbers alone decide, in exactly this order; the first that applies
// is the error, or null. b..e decide which fields are in the chain at all,
// so they come before the gaps and the coverage worked out from them.
function structureError(fields, miNums, sigNums) {
  const { instances, signatures, instanceErrors, signatureErrors, dupInstances, dupSignatures } = fields;
  // a. too many fields, unusable ones included: Message-Instance first;
  if (fields.miFields.length > MAX_CHAIN_LENGTH) return `PERMERROR: more than ${MAX_CHAIN_LENGTH} Message-Instance fields`;
  if (fields.sigFields.length > MAX_CHAIN_LENGTH) return `PERMERROR: more than ${MAX_CHAIN_LENGTH} DKIM2-Signature fields`;
  // b. a Message-Instance with no usable m=, the first top down;
  if (instanceErrors.length) return instanceErrors[0];
  // c. an m= given twice, the lowest;
  if (dupInstances.length) return `PERMERROR: Message-Instance m=${Math.min(...dupInstances)} is duplicated`;
  // d. a DKIM2-Signature with no usable i= (or an i=/m= out of range);
  if (signatureErrors.length) return signatureErrors[0];
  // e. an i= given twice, the lowest;
  if (dupSignatures.length) return `PERMERROR: DKIM2-Signature i=${Math.min(...dupSignatures)} is duplicated`;
  // f. a missing Message-Instance, from 1 up to the higher of the highest
  //    m= and the top signature's m= (a signed message has at least m=1);
  const sigM = (i) => (signatures[i].map.m === undefined ? 0 : parseInt(signatures[i].map.m, 10));
  const maxM = miNums.length ? miNums[miNums.length - 1] : 0;
  const maxI = sigNums.length ? sigNums[sigNums.length - 1] : 0;
  const upTo = Math.max(1, maxM, maxI ? sigM(maxI) : 0);
  for (let m = 1; m <= upTo; m++) if (!instances[m]) return `PERMERROR: Message-Instance m=${m} missing`;
  // g. the highest Message-Instance is covered by the m= of ANY signature,
  //    not only the top one (i= hop count and m= need not track together);
  if (!sigNums.some((i) => sigM(i) >= maxM)) return `PERMERROR: Message-Instance m=${maxM} is not signed`;
  // h. a missing DKIM2-Signature, the lowest.
  for (let i = 1; i <= maxI; i++) if (!signatures[i]) return `PERMERROR: DKIM2-Signature i=${i} missing`;
  return null;
}

// §14.2 for one Message-Instance on its own: its tag-list syntax (§8: a
// fragment that is not a well-formed tag, a tag given twice, an h= hash-set
// that is not name:digest:digest with base64 digests, or an empty "|" or
// "," member, §9.3), then its missing tags, then a duplicate hash algorithm
// anywhere in h=, then its Recipe (the whole document, then each step),
// whether or not the chain walk reaches it. Returns { sets, nullRecipe }
// (the parsed h= hash-sets; whether its Recipe is a Null Recipe, "b": null)
// or { error } (the PERMERROR text; recipe: it is the Recipe's).
function instanceContent(mi, m) {
  const who = `PERMERROR: Message-Instance m=${m}`;
  const hTag = mi.tags.find((t) => t.tag === 'h');
  let sets = null;
  if (hTag) { try { sets = parseHashSets(rawTagValue(hTag)); } catch (e) { /* syntax error */ } }
  if (mi.syntaxError || duplicateTag(mi.tags) || (hTag && !sets)) return { error: `${who} syntax error` };
  if (!hTag) return { error: `${who} tag=h missing` };
  // §9.3: an algorithm MUST NOT be present more than once, over the parsed
  // LIST (a map would silently drop the second occurrence).
  const algs = sets.map((s) => s.alg);
  if (new Set(algs).size !== algs.length) return { error: `${who} has a duplicate hash algorithm` };
  if ('r' in mi.map) {
    let rec;
    try {
      rec = decodeRecipe(mi.map.r);
      validateRecipeSteps(rec);
    } catch (e) {
      return { error: `${who} ${recipeErrorText(e)}`, recipe: true };
    }
    if (rec.b === null) return { sets, nullRecipe: true };
  }
  return { sets };
}

// §14.2 for one DKIM2-Signature on its own: its tag-list syntax, then its
// missing or unexpected tags, then its tag values, then its s= (§10.9: the
// items parse, every item's value a base64string), then an exploded flag
// at i=1 (§12.5, contract E6), then no Selector twice and no more than
// MAX_SIGNATURES items; no more than MAX_RECIPIENTS rt= addresses is
// checked just before the duplicates. Returns the PERMERROR text, or
// null with the decoded mf=/rt= (s.mf, s.rts) and s= items (s.sets) kept
// on the signature for the checks that follow.
function signatureContentError(s, i) {
  const who = `PERMERROR: DKIM2-Signature i=${i}`;
  if (s.syntaxError || duplicateTag(s.tags)) return `${who} syntax error`;
  for (const t of ['i', 'm', 't', 'd', 's']) if (!(t in s.map)) return `${who} tag=${t} missing`;
  // §10.7: an nd= signature has no mf= or rt=; any other has both.
  const hasNd = 'nd' in s.map;
  for (const t of ['mf', 'rt']) {
    if (hasNd && t in s.map) return `${who} tag=${t} was unexpected`;
    if (!hasNd && !(t in s.map)) return `${who} tag=${t} missing`;
  }
  // §10.4: t= is 1*DIGIT. Read the raw value: parseTagList strips internal
  // WSP, which would turn "12 34" into "1234".
  if (!/^[0-9]+$/.test(rawTagValue(s.tags.find((t) => t.tag === 't')))) return `${who} syntax error`;
  // §10.3: the n= nonce value MUST NOT exceed 64 characters.
  if ('n' in s.map && s.map.n.length > 64) return `${who} n= nonce exceeds 64 characters`;
  // §10.5/§10.6: mf= and each rt= are base64 of a path in angle brackets.
  if (!hasNd) {
    s.mf = decodePath(s.map.mf);
    s.rts = s.map.rt.split(',').map(decodePath);
    if (s.mf === null || s.rts.includes(null)) return `${who} syntax error`;
  }
  s.sets = parseSigSets(rawTagValue(s.tags.find((t) => t.tag === 's')));
  // §10.9: every item carries a non-empty base64 signature, whatever its
  // algorithm (contract D3). Syntax, so before the duplicates (C9), as for
  // the hashes of h=.
  if (!s.sets || s.sets.some((ss) => !BASE64.test(ss.sig))) return `${who} syntax error`;
  // §12.5, §14.2: the very first signature MUST NOT carry the exploded
  // flag (f= is a "," list; parseTagList has removed its WSP). A header
  // well-formedness check, so before any key is fetched.
  if (i === 1 && 'f' in s.map && s.map.f.split(',').includes('exploded')) return `${who} has an exploded flag`;
  // Local policy (MAX_RECIPIENTS): after every syntax error and the
  // exploded flag, before the duplicates and the item limit -- the same
  // place in every implementation -- and before any key is looked up.
  if (s.rts && s.rts.length > MAX_RECIPIENTS) return `${who} has more than ${MAX_RECIPIENTS} recipients`;
  const dupErrors = checkSignatureDuplicates(s.sets, i);
  if (dupErrors.length) return dupErrors[0];
  return null;
}

// The report entry for one DKIM2-Signature, before any check of it.
function signatureLevel(sig, i) {
  return {
    kind: 'signature', i, m: sig.map.m === undefined ? null : parseInt(sig.map.m, 10),
    tags: sig.tags.map((t) => ({ tag: t.tag, value: t.value })),
    items: [], result: 'not-checked', detail: '', errors: [], // timestamp, custody: once checked
  };
}

// Recipe breakdown (§5/§9.2) for the report: decode r= and show what it
// changed -- a readable summary in the r= tag, the decoded Recipe JSON, and
// per-header current<-previous values (matching the /validate/ display).
function recipeBreakdown(mi, m, chain, level) {
  if (!('r' in mi.map)) return;
  let rec;
  try { rec = decodeRecipe(mi.map.r); } catch (e) { return; }
  const hasH = 'h' in rec;
  level.recipe = rec.b === null ? 'null' : (hasH || Array.isArray(rec.b)) ? 'diff' : 'none';
  level.body_recipe = rec.b === null ? 'null' : (Array.isArray(rec.b) ? 'diff' : 'none');
  level.recipe_json = rec;
  // Replace the raw base64 r= value in the tag grid with a readable summary.
  const rtag = level.tags.find((t) => t.tag === 'r');
  if (rtag) rtag.value = recipeSummary(rec);
  // Per-header current<-previous, only when the previous state exists.
  if (hasH && chain.has(m - 1)) {
    for (const name of Object.keys(rec.h).sort()) {
      const cur = displayText(chain.headerValues(m, name).join(' / '));
      const pre = displayText(chain.headerValues(m - 1, name).join(' / '));
      level.header_recipes.push({
        name,
        current: cur.length ? cur : '(absent)',
        previous: pre.length ? pre : '(absent)',
      });
    }
  }
}

// Contract C9, from §14.3 on: an error's place in §14 order, as a key
// compared element by element. §14.3, §14.5/§14.6 (one step since -08,
// contract D3) and §14.8 (checks made per signature) go lowest i= first.
// §14.4 goes as C4 walks it: an unexpected top nd=, the envelope, then each
// signature S from i=1 up (S against the one below it, then S's own mf=
// against its d=). (§14.2 and §14.7 have each ended the verification before
// any of these is made.)
export function c9Key(text) {
  const num = (re) => { const m = re.exec(text); return m ? parseInt(m[1], 10) : 0; };
  const i = num(/\bi=(\d+)/);
  if (/ signature (?:expired|is from the future)$/.test(text)) return [3, i];
  if (/ unexpected nd= tag$/.test(text)) return [4, 0];
  if (/ (?:MAIL FROM|RCPT TO) .* did not match$/.test(text)) return [4, 1];
  if (/ nd= does not match$/.test(text)) return [4, 2, i + 1, 0];
  if (/ does not match the rt= of i=/.test(text)) return [4, 2, i, 0];
  if (/ mf= and d= do not match$/.test(text)) return [4, 2, i, 1];
  if (/ (?:matching From is not authentic|From \S+ forbids subdomain signing|From has more than one address|From uses a domain literal|policy for \S+ unavailable|multiple records for \S+ policy)$/.test(text)) return [8, i];
  if (/ public key | selector \S+ (?:incorrect signature|algorithm unknown)$| no group of signatures passed$/.test(text)) return [5, i];
  return [9];
}

// -08 §14.6 steps 5-7 and §14.7 steps 3-5 (contract D3, D4): combine the
// intermediate results of the items of an s= or h= tag, each { state, text,
// group } in tag order, into the tag's result: { state, text } (text null
// for a pass). A "," group (sig-all / hash-all) passes when every item
// does; is TEMPERROR when every item that does not pass is; else FAIL if
// any item fails; else PERMERROR. The "|" groups (sig-any / hash-any): any
// PASS, else any TEMPERROR, else any FAIL, else PERMERROR. (Hashes have no
// TEMPERROR, so the same rules serve both.) The text reported, so that every
// verifier agrees: with one group, the first item whose own result is the
// group's; with more, noGroup for a FAIL, else the first item with that
// result.
const STATE_ORDER = ['pass', 'temperror', 'fail', 'permerror'];
function combineGroups(items, noGroup) {
  const groups = [];
  for (const it of items) (groups[it.group] ||= []).push(it);
  const allState = (g) => {
    if (g.every((it) => it.state === 'pass')) return 'pass';
    const notPass = g.filter((it) => it.state !== 'pass');
    if (notPass.every((it) => it.state === 'temperror')) return 'temperror';
    return g.some((it) => it.state === 'fail') ? 'fail' : 'permerror';
  };
  const states = groups.map(allState);
  const state = STATE_ORDER.find((s) => states.includes(s));
  if (state === 'pass') return { state, text: null };
  if (groups.length > 1 && state === 'fail') return { state, text: noGroup };
  return { state, text: items.find((it) => it.state === state).text };
}

// -08 §14.7 for one Message-Instance m (contract D4): each hash-set in h=
// order is PASS when its header and body hashes both match, FAIL naming the
// header hash, else the body hash, when one does not, and PERMERROR when
// its algorithm is not implemented. Every set is checked. Records what it
// found in level, and returns the instance's error text, or null. noBody:
// the state is below a Null Recipe, so no body hash is compared.
async function checkHashes(chain, m, sets, level, noBody) {
  const items = [];
  const header = [], bodyRes = [];
  for (const s of sets) {
    let state = 'pass', text = null;
    if (!Object.hasOwn(HASH_ALGS, s.alg)) {
      state = 'permerror';
      text = `PERMERROR: Message-Instance m=${m} algorithm ${s.alg} unknown`;
      header.push([s.alg, 'unknown']);
      bodyRes.push([s.alg, 'unknown']);
    } else if (await chain.headerHash(m, s.alg) !== s.headerHash) {
      state = 'fail';
      text = `FAIL: Message-Instance m=${m} header hash ${s.alg} mismatch`;
      header.push([s.alg, 'mismatch']);
      bodyRes.push([s.alg, 'not-checked']);
    } else {
      header.push([s.alg, 'match']);
      if (noBody) bodyRes.push([s.alg, 'not-checked']);
      else if (await chain.bodyHash(m, s.alg) !== s.bodyHash) {
        state = 'fail';
        text = `FAIL: Message-Instance m=${m} body hash ${s.alg} mismatch`;
        bodyRes.push([s.alg, 'mismatch']);
      } else bodyRes.push([s.alg, 'match']);
    }
    items.push({ state, text, group: s.group });
  }
  // The report: one set's verdict as it is, several named by algorithm.
  const show = (list) => (list.length === 1 ? list[0][1] : list.map(([a, r]) => `${a} ${r}`).join(', '));
  level.header_hash = show(header);
  level.body_hash = show(bodyRes);
  return combineGroups(items, `FAIL: Message-Instance m=${m} no group of hashes passed`).text;
}

// errors sorted into C9 order (stable: ties keep the order found).
function primaryFirst(errors) {
  const cmp = (a, b) => {
    for (let k = 0; k < Math.max(a.length, b.length); k++) {
      const d = (a[k] ?? 0) - (b[k] ?? 0);
      if (d) return d;
    }
    return 0;
  };
  return errors.map((text, n) => ({ text, n, key: c9Key(text) }))
    .sort((a, b) => cmp(a.key, b.key) || a.n - b.n)
    .map((e) => e.text);
}

// -08 §14.5/§14.6 for signature i, one step (contract D3): every sig-set in
// s= order gets an intermediate result -- PERMERROR "algorithm unknown" for
// an algorithm not implemented (no key is fetched for it), the §14.5 key
// error, or PASS / FAIL "incorrect signature" -- each recorded in
// level.items; then the groups are combined (combineGroups). Every item is
// checked, a "|" alternative that passes included. Returns { state, text }.
async function checkCrypto(sig, i, sigSets, instances, signatures, fetchKey, level) {
  // Signing input = MI 1..m then DKIM2-Signature 1..i (target blanked).
  // Build `ordered` from the actual parsed Field objects so the target
  // signature matches by REFERENCE inside signingInput() (which blanks s=
  // only for the element that is `=== sig.field`).
  const ordered = [];
  for (let m = 1; m <= level.m; m++) ordered.push(instances[m].field);
  for (let k = 1; k <= i; k++) ordered.push(signatures[k].field);
  const inputBytes = binaryToBytes(signingInput(ordered, sig.field));
  const inputHash = await sha256Bytes(inputBytes);

  const who = `DKIM2-Signature i=${i}`;
  const items = [];
  for (const ss of sigSets) {
    let state, text = null, shown;
    if (!SUPPORTED_ALGS.has(ss.alg)) {
      state = 'permerror';
      text = `PERMERROR: ${who} selector ${ss.selector} algorithm unknown`;
      shown = 'algorithm unknown';
    } else {
      try {
        const key = await fetchKey(ss.selector, sig.map.d);
        const sigBytes = b64ToBytes(ss.sig);
        // §10.9/§14.5: the key must be of the algorithm's type (k= is case
        // significant; an unknown k= is never read as RSA).
        if (key.k !== KEY_TYPE[ss.alg]) throw new Error('key-mismatch');
        let ok;
        if (ss.alg === 'ed25519-sha256') ok = await verifyEd25519(key.p, sigBytes, inputHash);
        else if (ss.alg === 'nistp384-sha384') ok = await verifyP384(key.p, sigBytes, inputBytes);
        else ok = await verifyRsa(key.p, sigBytes, inputBytes);
        state = ok ? 'pass' : 'fail';
        if (!ok) text = `FAIL: ${who} selector ${ss.selector} incorrect signature`;
        shown = ok ? 'pass' : 'incorrect signature';
      } catch (e) {
        if (e.message === 'ed25519-unsupported') {
          // A browser without WebCrypto Ed25519 has not implemented it.
          state = 'permerror';
          text = `PERMERROR: ${who} selector ${ss.selector} algorithm unknown`;
          shown = 'ed25519 unsupported in this browser';
        } else if (DEFINITIVE_KEY_ERRORS.has(e.message) || ['key-mismatch', 'key-malformed', 'key-short'].includes(e.message)) {
          state = 'permerror';
          shown = keyErrorDetail(e, ss.selector);
          text = `PERMERROR: ${who} ${shown}`;
        } else {
          // key-temperror, or a DoH answer that could not be read: trying
          // again later may give a key.
          state = 'temperror';
          shown = keyErrorDetail(new Error('key-temperror'), ss.selector);
          text = `TEMPERROR: ${who} ${shown}`;
        }
      }
    }
    level.items.push({ selector: ss.selector, algorithm: ss.alg, result: shown });
    items.push({ state, text, group: ss.group });
  }
  return combineGroups(items, `FAIL: ${who} no group of signatures passed`);
}



// The undo walk: rebuild the message state at each instance, top-down, by
// applying each Message-Instance's Recipe to the state above it (§5). The
// reference for planChain() (plan.js), which must give the same answers;
// opts.undoWalk selects it. body is the current body's octets (Uint8Array).
// Returns the chain interface verifyOnce() reads:
//  - undoBroken / undoBrokenReason: the m whose Recipe could not be undone
//    and its error text (recipeErrorText), or null; undoBrokenStage:
//    'decode' (the Recipe on its own is malformed) or 'apply' (it does not
//    fit the message: a copy past the end);
//  - nullBodyAt: the highest m with a null body Recipe; nullBodyInstances:
//    every such m;
//  - has(m): the state at m was reached; noBody(m): its body is gone;
//  - headerHash(m, alg) / bodyHash(m, alg): base64 §6 hashes of that state;
//  - headerValues(m, name): the trimmed values of a field, document order;
//  - checkBottom(recipe): dry-run the m=1 Recipe; throws as applyRecipe.
export function undoChain(headers, body, instances, maxM) {
  // state[m] = { fields, bodyLines } representing the message at instance m.
  const states = {};
  states[maxM] = { fields: headers.slice(), bodyLines: bodyToLines(bytesToBinary(body)) };
  const nullBodyInstances = new Set(); // every m whose body Recipe is null
  let nullBodyAt = null; // highest m whose body Recipe is null (§5.2)
  let undoBroken = null; // m at which undo became impossible
  let undoBrokenReason = null; // its error text (recipeErrorText)
  let undoBrokenStage = null; // 'decode': the Recipe on its own; 'apply': against the message
  for (let m = maxM; m >= 2; m--) {
    const mi = instances[m];
    // §9/§12.1: r= is optional; with no Recipes the previous instance is
    // this same message (a difference shows as a hash mismatch below).
    if (!('r' in mi.map)) { states[m - 1] = { ...states[m] }; continue; }
    let recipe;
    try {
      recipe = decodeRecipe(mi.map.r);
      validateRecipeSteps(recipe);
    } catch (e) {
      undoBroken = m;
      undoBrokenReason = recipeErrorText(e);
      undoBrokenStage = 'decode';
      break;
    }
    try {
      // decodeRecipe() has checked the §5 schema.
      if (states[m].noBody) {
        // Below a null body Recipe the body is gone: apply the header Recipe
        // only and carry on.
        validateBodyRecipe(recipe.b); // "c" order still checked; body not applied
        states[m - 1] = { fields: 'h' in recipe ? applyHeaderRecipe(states[m].fields, recipe.h) : states[m].fields, bodyLines: states[m].bodyLines, noBody: true };
        if (recipe.b === null) nullBodyInstances.add(m);
      } else if (recipe.b === null) {
        // §5.2 null "b": the previous body cannot be recreated, but the
        // header Recipe is mandatory and the header history is still
        // checkable. Sticky: every lower instance is header-hash-only.
        states[m - 1] = { fields: 'h' in recipe ? applyHeaderRecipe(states[m].fields, recipe.h) : states[m].fields, bodyLines: states[m].bodyLines, noBody: true };
        nullBodyInstances.add(m);
        if (nullBodyAt === null) nullBodyAt = m;
      } else {
        states[m - 1] = applyRecipe(recipe, states[m]);
      }
    } catch (e) {
      undoBroken = m;
      undoBrokenReason = recipeErrorText(e);
      undoBrokenStage = 'apply';
      break;
    }
  }
  const hdrBytes = {};
  return {
    undoBroken, undoBrokenReason, undoBrokenStage, nullBodyAt, nullBodyInstances,
    has: (m) => !!states[m],
    noBody: (m) => !!states[m].noBody,
    headerHash(m, alg) {
      if (!hdrBytes[m]) hdrBytes[m] = binaryToBytes(canonHeaderHash(signedFields(states[m].fields)));
      return hashB64(hdrBytes[m], alg);
    },
    bodyHash: (m, alg) => hashB64(binaryToBytes(canonBody(linesToBody(states[m].bodyLines))), alg),
    headerValues: (m, name) => headerValues(states[m].fields, name),
    checkBottom: (recipe) => { applyRecipe(recipe, states[1]); },
  };
}

// Start the DoH lookup of every distinct selector._domainkey.domain the
// DKIM2-Signatures name for an algorithm we implement, all at once, and
// return a fetchKey(selector, domain) that answers from them. A prefetched
// answer that is definitive (a key, NXDOMAIN, no TXT record, an unusable
// record) is used as it is; anything else (a timeout, SERVFAIL, a network
// error) is looked up again the ordinary way, so every verdict is what it
// would have been without the prefetch.
// At most PREFETCH_MAX lookups are started, top signature first; a key
// not prefetched is looked up the ordinary way if it is ever needed.
const PREFETCH_MAX = 8;
function prefetchKeys(signatures, sigNums, dohOpts) {
  const pending = new Map();
  for (const i of sigNums.slice().reverse()) {
    const sig = signatures[i];
    const sTag = sig.tags.find((t) => t.tag === 's');
    const sets = sTag && parseSigSets(rawTagValue(sTag));
    if (!sets || sig.map.d === undefined) continue;
    for (const ss of sets) {
      if (!SUPPORTED_ALGS.has(ss.alg)) continue;
      const name = keyName(ss.selector, sig.map.d);
      if (pending.has(name)) continue;
      if (pending.size >= PREFETCH_MAX) break;
      // Settled into an outcome, so an unawaited failure is never unhandled.
      pending.set(name, dohFetchKey(ss.selector, sig.map.d, dohOpts)
        .then((key) => ({ key }), (err) => ({ err })));
    }
  }
  return async (selector, domain) => {
    const p = pending.get(keyName(selector, domain));
    if (p) {
      const { key, err } = await p;
      if (!err) return key;
      if (err instanceof Error && DEFINITIVE_KEY_ERRORS.has(err.message)) throw err;
    }
    return dohFetchKey(selector, domain, dohOpts);
  };
}

// §14.5 wording, naming the Selector.
function keyErrorDetail(e, selector) {
  const map = {
    'key-notfound': 'does not exist',
    'key-multiple': 'has multiple records',
    'key-syntax': 'has a syntax error',
    'key-revoked': 'has been revoked',
    'key-mismatch': 'algorithm mismatch',
    'key-malformed': 'is malformed',
    'key-short': 'too short',
    'key-temperror': 'could not be fetched',
  };
  return e.message in map ? `public key ${selector} ${map[e.message]}` : String(e.message || e);
}

// §14.4 / §7.1 item 1: the Chain of Custody errors for signature i (empty
// when it holds). Against the signature P below it:
//  - after an nd= signature, d= must be exactly P's nd= (§12.3), and nothing
//    else is compared;
//  - an nd= signature, or one with mf=<>, must have its d= relaxed-matched
//    by a domain in P's rt= (rt= is Parameter1, d= Parameter2);
//  - otherwise mf= must relaxed-match a domain in P's rt= (mf= Parameter1).
// Then every signature with a non-null mf= relaxed-matches its d= (§7.1
// item 2). An nd= on the top signature is unexpected: inbound, there is no next
// signature to carry it (§12.3's out-of-band case is a signer's concern).
function custodyErrors(signatures, i, maxI) {
  const S = signatures[i];
  const d = sigDomain(S);
  const errs = [];
  const hasNd = 'nd' in S.map;
  if (hasNd && i === maxI) errs.push(`FAIL: DKIM2-Signature i=${i} unexpected nd= tag`);
  const nullMf = !hasNd && S.mf === '<>';
  if (i > 1) {
    const P = signatures[i - 1];
    if ('nd' in P.map) {
      if (d !== P.map.nd.toLowerCase()) errs.push(`FAIL: DKIM2-Signature i=${i - 1} nd= does not match`);
    } else if (hasNd || nullMf) {
      if (!P.rts.some((r) => relaxedMatch(addrDomain(r), d))) {
        errs.push(`FAIL: DKIM2-Signature i=${i} d= does not match the rt= of i=${i - 1}`);
      }
    } else if (!P.rts.some((r) => relaxedMatch(addrDomain(S.mf), addrDomain(r)))) {
      errs.push(`FAIL: DKIM2-Signature i=${i} mf= does not match the rt= of i=${i - 1}`);
    }
  }
  // S's own mf= against its d=, after S against P (the order C4 walks).
  if (!hasNd && !nullMf && !relaxedMatch(addrDomain(S.mf), d)) {
    errs.push(`FAIL: DKIM2-Signature i=${i} mf= and d= do not match`);
  }
  return errs;
}

// Normalize an envelope address for the §14.4 EXACT comparison: strip one
// leading '<' and trailing '>', split on the LAST '@' into localpart+domain,
// lower-case ONLY the domain (the local part case is significant), and keep
// the local part verbatim. An address with no '@' is returned as-is.
function normalizeAddr(a) {
  let s = String(a == null ? '' : a).trim();
  if (s.startsWith('<')) s = s.slice(1);
  if (s.endsWith('>')) s = s.slice(0, -1);
  const at = s.lastIndexOf('@');
  if (at < 0) return s;
  return s.slice(0, at) + '@' + s.slice(at + 1).toLowerCase();
}

// §14.4: the actual delivery MAIL FROM / RCPT TO MUST EXACTLY match (NOT the
// relaxed algorithm) the mf=/rt= of the highest-numbered DKIM2-Signature;
// only the domain is lower-cased. Applies only when the caller supplies the
// real envelope (opts.mailFrom + opts.rcptTo); the browser paste case has no
// envelope and skips this check. An nd= signature (no mf=/rt=, and already
// an error on top) and an empty '<>' reverse-path skip the MAIL FROM
// comparison.
function envelopeErrors(sig, i, opts) {
  const mailFrom = opts.mailFrom;
  const rcptTo = opts.rcptTo;
  if (typeof mailFrom !== 'string' || !Array.isArray(rcptTo) || rcptTo.length === 0) return [];
  if ('nd' in sig.map) return [];
  if (sig.mf !== '<>' && normalizeAddr(sig.mf) !== normalizeAddr(mailFrom)) {
    return [`FAIL: DKIM2-Signature i=${i} MAIL FROM ${mailFrom} did not match`];
  }
  const rtNorm = sig.rts.map(normalizeAddr);
  for (const rcpt of rcptTo) {
    if (!rtNorm.includes(normalizeAddr(rcpt))) {
      return [`FAIL: DKIM2-Signature i=${i} RCPT TO ${rcpt} did not match`];
    }
  }
  return [];
}
