// renderReport() on a minimal stand-in for the DOM: just enough of
// document.createElement and Element for report.js.
import { test } from 'node:test';
import assert from 'node:assert/strict';

class El {
  constructor(tag) { this.tag = tag; this.className = ''; this.textContent = ''; this.children = []; }
  appendChild(c) { this.children.push(c); return c; }
  replaceChildren(...c) { this.children = c; }
  get text() { return [this.textContent, ...this.children.map((c) => c.text)].join(' '); }
}
globalThis.document = { createElement: (tag) => new El(tag) };
const { renderReport } = await import('../report.js');

const render = (rep) => { const out = new El('div'); renderReport(rep, out); return out; };

// A pass is always fully verified (a Null Recipe makes it a localpass or a
// PERMERROR), so the page has no "not fully verified" note.
test('E2: no "not fully verified" note, whatever fullyVerified says', () => {
  for (const rep of [{ overall: 'pass', fullyVerified: false, summary: 's' }, { overall: 'pass', fullyVerified: true },
    { overall: 'localpass', fullyVerified: false, summary: 'Message-Instance m=2 has a null recipe' }]) {
    const out = render({ levels: [], ...rep });
    assert.equal(out.children[0].textContent, 'Overall: ' + rep.overall);
    assert.doesNotMatch(out.text, /fully verified/i);
  }
});

test('a localpass is amber, and says which instance has the Null Recipe and who set it', () => {
  const out = render({
    overall: 'localpass', fullyVerified: false, summary: 'Message-Instance m=2 has a null recipe', errors: [],
    nullRecipes: [{ m: 2, domain: 'example.org' }, { m: 3, domain: 'example.net' }],
    levels: [{ kind: 'instance', m: 2, result: 'localpass', detail: 'Message-Instance m=2 has a null recipe', tags: [] }],
  });
  assert.equal(out.children[0].textContent, 'Overall: localpass');
  assert.match(out.children[0].className, /\bwarn\b/);
  assert.match(out.children[1].textContent,
    /^Local pass: verifies, but Message-Instance m=2 has a Null Recipe \(set by example\.org, example\.net\), so the earlier body cannot be checked\./);
  assert.match(out.children[2].className, /\bwarn\b/);
  assert.match(out.children[2].text, /Message-Instance m=2 — localpass/);
});

test('E1: a message with no DKIM2 header fields shows as none', () => {
  const out = render({ overall: 'none', fullyVerified: false, summary: 'No DKIM2 header fields found', errors: [], levels: [] });
  assert.equal(out.children[0].textContent, 'Overall: none');
  assert.match(out.children[0].className, /\bnone\b/);
  assert.equal(out.children[1].textContent, 'No DKIM2 header fields found');
});

test('E3: a From that fails shows its reason; one Authentic by policy shows why', () => {
  const sig = (from) => ({ kind: 'signature', i: 1, m: 1, result: 'pass', tags: [], items: [], from });
  assert.match(render({ overall: 'fail', levels: [sig({ ok: false, detail: 'FAIL: DKIM2-Signature i=1 From x.example forbids subdomain signing' })] }).text,
    /From: FAIL — FAIL: DKIM2-Signature i=1 From x\.example forbids subdomain signing/);
  assert.match(render({ overall: 'pass', levels: [sig({ ok: true, detail: 'Authentic: d= is below x.example' })] }).text,
    /From: Authentic: d= is below x\.example/);
});
