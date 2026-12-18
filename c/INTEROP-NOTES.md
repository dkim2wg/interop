# DKIM2 C Implementation — Interop Issue Log

Issues encountered during implementation and cross-implementation testing.
Useful for quality-of-implementation documents and advice to future implementors.

---

## 1. Trailing semicolon in tag-value header values

**Impact:** Signature verification failures across implementations.

**Detail:** The spec ABNF allows (and some implementations require) a trailing
semicolon after the last tag in a tag-list. Python's signer always appends `;`
after the final tag:

```
Message-Instance: m=1; h=sha256:...:...;
DKIM2-Signature: i=1; ...; s=sel:alg:sigval;
```

Our C implementation omitted the trailing semicolon. Since §8.5/§9.5
canonicalization deletes all whitespace but retains `;`, the canonicalized
signing input differed:

```
# Python signed:
message-instance:m=1;h=sha256:...:...;\r\n
# C signed:
message-instance:m=1;h=sha256:...:...\r\n
```

**Fix needed:** Implementations MUST either:
- Always emit a trailing semicolon (and verify by preserving raw form), OR
- Document clearly whether they include/exclude it, so verifiers can reconstruct

**Recommendation to spec:** Add a clear normative statement on whether the
trailing semicolon is required, optional, or forbidden.

---

## 2. Verifier must use raw header bytes, not reconstructed form

**Impact:** Cross-implementation signature failures.

**Detail:** Our C verifier initially reconstructed the signing input by calling
format functions (`dkim2_mi_format`, `dkim2_sig_format`) on the parsed structs.
This loses any formatting details from the original header (trailing semicolons,
specific whitespace, folding).

The correct approach is:

- For MI headers: use the raw header value as received (preserving original byte
  sequence), then canonicalize it.
- For the target DKIM2-Signature: take the raw header value and blank out the
  signature bytes within the s= tag, preserving everything else (including any
  trailing semicolon).

Python's verifier does this correctly:

```python
# Find s= tag, strip sig values, preserve trailing ";" if present
trailing = ";" if re.search(r";\s*(?:\r?\n)?$", sig_hdr) else ""
incomplete_sig = prefix + ",".join(stripped_items) + trailing
```

**Recommendation to spec:** §10 should explicitly state that the verifier MUST
reconstruct the signing input by zeroing sig values in the raw header byte
sequence, not by re-serializing from a parsed representation.

---

## 3. Timestamp check breaks stored/test emails

**Impact:** All test emails with fixed timestamps fail after 14 days.

**Detail:** The spec requires signatures to be verified within a 14-day window
(§10.3). Test suites use fixed timestamps for reproducibility (e.g., Python uses
`t=1740000000`). This means test emails expire.

Python's verifier performs no timestamp check at all. Our C verifier enforces
the 14-day window strictly.

**Fix:** Implementations should provide a `--ignore-timestamps` flag (or
equivalent API) for testing and forensic purposes.

**Recommendation to spec:** Consider recommending that implementations expose a
way to disable expiry checking for testing and archived mail analysis.

---

## 4. Dangling pointer after taglist_free (C-specific)

**Impact:** Incorrect algorithm detection during DNS key parsing; sporadic
verification failure.

**Detail:** In `parse_key_record`, `tag_get(tl, "k")` returns a pointer into
the taglist's internal memory. After `taglist_free(tl)`, that pointer points to
freed memory. Subsequent `strcmp(alg, "ed25519")` would read garbage — in
practice it read `'k'` (the tag name byte), causing the key type to be
unrecognised.

```c
/* WRONG: alg points into freed taglist memory */
const char *k_tag = tag_get(tl, "k");
taglist_free(tl);
if (strcmp(alg, "ed25519") == 0) ...   /* UB: k_tag is dangling */

/* CORRECT: strdup before freeing */
char *alg = strdup(k_tag ? k_tag : "rsa");
taglist_free(tl);
```

This was hard to debug because the bug only manifested when the garbage byte
happened to differ from the first character of the expected string.

---

## 5. addr_domain() off-by-one in angle-bracket stripping

**Impact:** Domain extraction from `<user@example.com>` returned `example.co`
instead of `example.com`.

**Detail:** Pointer arithmetic mistake: `end` was being used as an exclusive
pointer, but the `>` stripping loop was consuming `\0` as well as `>`, leaving
`end` pointing one character short.

```c
/* WRONG: consumes \0 and then > */
while (end > at && (*end == '>' || *end == '\0')) end--;

/* CORRECT: use end[-1] for exclusive-end pointer */
while (end > at && end[-1] == '>') end--;
```

---

## 6. DNS constants C_IN / T_TXT not available on macOS without BIND_8_COMPAT

**Impact:** Build failure on macOS.

**Detail:** `C_IN` and `T_TXT` are legacy BIND 8 constants. On macOS, they are
only available when `BIND_8_COMPAT` is defined. The POSIX resolver API provides
`ns_c_in` and `ns_t_txt` (from `<arpa/nameser.h>`) without this define.

```c
/* Portable: */
res_query(qname, ns_c_in, ns_t_txt, answer, sizeof answer);
```

Also requires `<netdb.h>` for `h_errno`/`TRY_AGAIN`, and `<openssl/x509.h>`
for `d2i_PUBKEY`.

---

## 7. libmilter build: sm_os.h must be at include/sm/sm_os.h

**Impact:** libmilter fails to compile from sendmail source.

**Detail:** `include/sm/config.h` includes `"sm_os.h"` (quoted, not angle),
meaning it searches relative to its own directory (`include/sm/`). The file
must exist at `include/sm/sm_os.h`. There is no Darwin-specific one in the
sendmail 8.18.2 distribution's `include/sm/os/` directory (which only has
files for specific OS variants like FreeBSD, Linux, etc.).

The fix is to create `include/sm/sm_os.h` manually for Darwin with the
correct defines (`SM_CONF_STRL=1`, `MI_SOMAXCONN=-1`, etc.), modelled on
the FreeBSD one.

The sendmail `Build` script (which uses the `devtools/` system) handles all
of this automatically — prefer using it over manual compilation.

---

## 8. MAIL FROM format: with vs without angle brackets

**Impact:** MAIL FROM matching failures between implementations.

**Detail:** Different contexts provide MAIL FROM in different formats:

- libmilter: `<sender@example.com>` (with angle brackets)
- Python CLI: `sender@example.com` (without angle brackets, per `--mailfrom`)
- DSN (null reverse-path): `<>` or `""`

The `mf=` tag stores the base64 encoding of whatever was passed. Both `addr_domain()`
and the local-part comparison must handle both formats.

**Resolution (2026-07):** Per spec §7.5/§7.6, `mf=`/`rt=` MUST carry the bracketed
RFC5321 path. The C signer now normalizes at encode time — `dkim2_sign.c`'s
`to_rfc5321_path()` wraps a bare address in `<...>` before base64-encoding
`mf=` and each `rt=` entry (NULL/empty mail_from becomes `<>`; an already-bracketed
value passes through unchanged). This makes bare CLI input (e.g. Python-style
`--mailfrom sender@example.com`) conformant too, so the historical bare-vs-bracketed
divergence between implementations is closed: all implementations (C, Perl, Python)
now emit and require bracketed `mf=`/`rt=`. The verifier hard-fails (PERMERROR)
any present `mf=` or `rt=` entry that isn't bracketed — see note 9 below.

---

## 9. MAIL FROM / RCPT TO matching in CLI verifier

**Impact:** The CLI verifier has no way to provide envelope data.

**Detail:** DKIM2 Chain of Custody verification requires matching the MAIL FROM
and RCPT TO from the SMTP envelope against the `mf=` and `rt=` tags in the
signature. A CLI tool verifying a stored `.eml` file has no access to the
original SMTP envelope.

Options:
- Skip the envelope check when not provided (our current approach)
- Read MAIL FROM from `Return-Path:` header
- Accept `--mailfrom` and `--rcptto` CLI flags

Python's verifier appears to skip envelope matching entirely when verifying
stored test emails, as the check is not in the verify path for the test suite.

**Resolution (2026-07):** Independent of the envelope-matching question above,
`dkim2_verify.c` now enforces the bracketing format of `mf=`/`rt=` themselves
(spec §7.5/§7.6) regardless of whether envelope data is available to cross-check
against: in the per-signature loop, a present `mf=` that isn't `<...>`-bracketed,
or any `rt=` entry that isn't `<...>`-bracketed, is a PERMERROR citing the
relevant spec section. `<>` (null reverse-path) passes. `nd=` hops carry no
mf=/rt= and are unaffected.

---

## 10. Header hash mismatch vs signature mismatch — two distinct failure modes

**Impact:** Diagnostics confusion.

**Detail:** During interop testing, some emails fail with "signature verification
failed" and others fail with "header hash mismatch". These are two different
stages of verification and indicate different root causes:

- **Signature verification failed**: The cryptographic signature over the
  signing input doesn't verify. Most likely cause: different signing input
  (canonicalization difference, trailing semicolon, different header ordering).

- **Header hash mismatch**: The signature verified, but the `h=` field in
  Message-Instance doesn't match the computed header hash. This means the
  implementations compute header hashes differently (canonicalization for
  §5.2 vs §9.5 differ in how WSP is handled).

**Status:** Still being investigated at time of writing.

---

## 11. Ed25519 vs RSA failures differ

**Impact:** Diagnostics confusion.

**Detail:** In our test run, ed25519 emails fail with "signature verification
failed", while RSA emails fail with "header hash mismatch". This suggests:

- For ed25519: the signing input itself differs (canonicalization issue)
- For RSA: the signing input matches (sig verifies) but the hash computation
  in the MI differs

This asymmetry may be because the RSA test emails happen to use the same
ordering/formatting for the signing input by coincidence, but the header hash
computation still differs.

---

## 13. Perl test keys were ephemeral (random at module load time)

**Impact:** All Perl-generated expected emails could not be cross-implementation
verified; the signed emails were useless for interop testing.

**Detail:** `DKIM2TestKeys.pm` generated fresh random RSA and Ed25519 keys each
time the test module was loaded. The expected email files were signed with these
ephemeral keys and committed to the repository. Since the keys were never
persisted:

- The Perl test suite verified its own output within a single run (sign and
  verify use the same ephemeral keys).
- `dkim2verify --dns-json` (then `verify-sig.pl`, reading `dns.json` with static public keys) always
  failed on these emails.
- The C verifier (also reading `dns.json`) always failed on these emails.

**Fix:** Rewrote `DKIM2TestKeys.pm` to load static private key PEM files from
the shared `keys/` directory (e.g. `sel1._domainkey.test1.dkim2.com.pem`).
Changed test domain names from `testN.example.com` to `testN.dkim2.com` to
match the shared key infrastructure. The `pubkey_callback` now reads from
`dns.json`. Regenerated all expected emails.

**Result:** All 10 Perl expected emails now pass C verification (and vice
versa). Together with 16 Python expected emails, all 26 expected files verify
cross-implementation.

---

## 14. Folded base64 hash values compared as strings (C-specific)

**Impact:** Body hash and header hash mismatches for any email whose
`Message-Instance` header was folded across multiple lines.

**Detail:** The `h=` tag in `Message-Instance` headers can span multiple
lines when folded for line-length compliance:

```
Message-Instance: m=1;
\th=sha256:tB8uwPQbcCHO6zvU0EnzEFWUKKBtwyzmrxeavy4Jn1g=:XI228V/720
\tXNelm76DFKQf934iOEQQCt6wZ3uKCIr9Q=;
```

Our C verifier parsed the raw folded string into the `body_hash` field
(containing `XI228V/720\r\n\tXNelm76...=`) then compared it with
`strcmp` against the computed hash (`XI228V/720XNelm76...=`). The folded
whitespace in the stored value caused the comparison to always fail.

Two fixes applied:
1. `parse_hsets()`: strip all FWS from the h= value before tokenising on `:`,
   so the colon-splitting works correctly even when a hash straddles a fold.
2. `dkim2_verify.c`: compare raw SHA-256 digest bytes rather than base64
   strings — `b64_decode` the stored hash value, then `memcmp` against the
   computed digest. This is robust to any encoding differences.

**Lesson:** Wherever a spec field contains base64 data that may be folded,
always compare decoded bytes, not the encoded string.

---

## 12. eml_parse stores entire file in memory

**Impact:** Memory usage for large messages.

**Detail:** Current `eml_parse()` reads the entire file, normalises line
endings into a new buffer (potentially doubling size), then copies headers and
body into separate allocations. For large attachments this is wasteful.

**TODO:** Rewrite to use a streaming parser that processes the file in chunks
without buffering the whole normalised form. The headers still need to be
fully buffered (for hash computation), but the body can be hashed on the fly.

---

## 15. 8bit DSNs + transport 8→7 conversion break DKIM2 signatures (spec §12)

**Impact:** A DKIM2-signed Delivery Status Notification verifies at the signer
but FAILS at a receiver reached across a non-8BITMIME hop.

**Detail:** Postfix's `bounce(8)` composes DSNs as **8bit** — the human-readable
`text/plain` part is `charset=utf-8; Content-Transfer-Encoding: 8bit` by default
(so the notice can carry non-ASCII addresses/subjects), and that `8bit`
propagates to the `multipart/report` container and the enclosed `message/rfc822`
part. This is independent of body content: a pure-ASCII bounce is still declared
8bit.

When a signer (here, our outbound milter) signs the 8bit DSN and it is then
relayed to a next hop that does **not** advertise `8BITMIME`, the MTA performs
an 8bit→7bit MIME conversion, rewriting `Content-Transfer-Encoding: 8bit` →
`7bit` (and re-encoding the body). That rewrite happens **after** signing, so the
DKIM2 Message-Instance header hash (which covers `Content-Transfer-Encoding`) no
longer matches → PERMFAIL header-hash mismatch. Confirmed empirically: delivered
to an 8BITMIME-advertising sink the DSN verifies `pass`; to a plain sink it
fails, differing only in that one header.

This is precisely spec **§12 "Preventing Transport Conversions"**: DKIM2 is
predicated on network-normal input and a transport conversion invalidates the
signature. It is a general interoperability hazard for *any* DKIM2 signer of
8bit content, not specific to bounces or to Postfix.

**Resolutions:**
- **Deployed mitigation (operational):** `disable_mime_output_conversion = yes`
  in Postfix `main.cf` — stops the 8→7 output conversion so the signed 8bit form
  survives to any hop. Trade-off: 8bit body sent as-is to non-8BITMIME servers
  (universally tolerated in practice). See `deploy/postfix-main.cf.patch` /
  `deploy/SERVER.md`.
- **Ideal (not readily achievable):** have the DSN generated as **7bit/us-ascii**
  in the first place, so there is nothing to downgrade. Postfix's `bounce(8)`
  does not expose a knob to force 7bit DSN notices, so this cannot be done by
  configuration alone — it would require patching the bounce templates / DSN
  generation. Recorded as an open interop issue: **a spec-conformant DKIM2
  signer should either ensure 7bit content or guarantee no downstream transport
  conversion**, and MTAs that auto-downgrade 8bit are hostile to DKIM2 integrity.

---

## 16. Leading WSP stripped before unfolding, not after (C-specific)

**Symptom:** a real Mailman list message verified in Perl, Python, Go and the
browser JS verifier but failed `Message-Instance m=2 header hash mismatch` in C.

`canon_header_for_hash()` applied §6.2 step 6 ("delete WSP at the start of the
value") to the *raw* header bytes, before the unfolding step had run:

```c
size_t vi = 0;
while (vi < vl && (v[vi] == ' ' || v[vi] == '\t')) vi++;   /* too early */
int in_wsp = 0;
for (size_t i = vi; i < vl; i++) { ... }                   /* unfolds here */
```

For a header folded *immediately after the colon* — which Gmail and Mailman both
emit — the value's raw bytes start with CRLF, so the pre-pass finds no leading
WSP to delete. The collapse loop then skips the CRLF, hits the space that opens
the continuation line, and emits it, leaving a stray leading SP:

```
Message-ID:\r\n <x@y>   ->  "message-id: <x@y>"   (wrong)
                            "message-id:<x@y>"     (Perl/Python/Go/JS)
```

The message that surfaced it had three such headers (`Message-ID:`,
`Archived-At:`, `List-Archive:`) of the 17 signed fields, so the hash was wrong
while every individual field *looked* right in a diff.

**Fix:** start the collapse loop already inside a WSP run (`int in_wsp = 1`), so
a leading WSP run is swallowed whichever side of the fold it sits on. The
separate pre-pass is then redundant and was removed. Covered by `test_hash.c`
(folded-after-colon, with and without a trailing space before the fold).

**Lesson:** ordering matters in the §6.2 step list, and the spec's step order is
not the only order that "looks" correct — see spec issue **S4**. Any step
phrased "at the start of the value" must run *after* unfolding, because
unfolding is what determines where the value starts.

---

## 17. NULL holes in the working header array crash the recipe undo (C-specific)

**Symptom:** SIGSEGV in `strchr` via `headers_for_name()` while undoing a
Mailman `Message-Instance` recipe. Latent until issue #16 was fixed — the header
hash mismatch had been short-circuiting before the recipe was ever applied.

`dkim2_apply_header_recipe()` processes each field named in the recipe's `h`
object in turn. Removing a field's existing instances blanks the slots rather
than compacting the array (compaction happens once, at the end):

```c
if (strcmp(tmp, fname) == 0) { free(working[i]); working[i] = NULL; }
```

The removal loop guards with `if (!working[i]) continue;`, but
`headers_for_name()` — called for the *next* field in the recipe — did not, and
dereferenced the hole. So any recipe naming **two or more** header fields, where
the first-processed one was present in the message, crashed. Single-field
recipes (all the existing tests) never hit it; Mailman recipes name a dozen
fields, so real list mail hit it every time.

**Fix:** skip NULL entries in both passes of `headers_for_name()`. Covered by a
multi-field-recipe case in `test_recipe.c`.

**Lesson:** a sentinel-holes-then-compact array is fine, but *every* reader of
the array has to know about the holes. Prefer compacting eagerly, or wrap the
array in an accessor that hides them.

---

## 18. §11.9 replay detection is deliberately not implemented

draft-06 added §11.9: a Verifier receiving multiple copies of a message that
carries no `exploded` flag SHOULD reject all of them. **No implementation here
does this, and that is a decision rather than an oversight.**

It is the only DKIM2 rule that requires a verifier to remember anything between
messages, so it needs a persistent cross-message store, a retention policy, and
somewhere to put the write. That machinery earns its keep at the volume where
DKIM replay is an actual abuse vector — Yahoo's scale, where the attack is
worth mounting. It does not pay for itself at ours, and none of these
implementations is the production path for mail at that volume anyway.

It is a SHOULD, not a MUST, so declining it is conformant. Two things worth
knowing if it is ever revisited:

**§11.9's suggested key over-detects.** It offers the m=1 Message-Instance
hash values as the message identity, and on its own terms that is right: those
hashes do identify one original message. The catch is that a message reaching a
recipient by two legitimate paths — a mailing list copy plus a direct Cc, or
two forwarding routes — genuinely *is* that same original message, arriving
twice because it was supposed to. It has identical m=1 hashes and two entirely
different signature chains, and keying on m=1 would reject one of the copies.

So the choice is about how tight the identity should be, not about correctness.
The topmost DKIM2-Signature is the tighter key: it matches only when the same
fully-signed bytes are re-injected, which is the attack itself, and it leaves
legitimate multi-path delivery alone. It also makes the `exploded` skip exact —
a list that signs once and sends identical bytes to every subscriber is
precisely the case the flag excuses, while a list signing per-recipient
(differing `rt=`) has distinct topmost signatures and never needs it.

**Checking and recording must be separated.** An SMTP retry after a 4xx is
byte-identical to the original, so recording at verify time would make every
legitimate retry flag itself as a replay on the next attempt. Only the accept
path may write.

---

## 19. §12.1.2 point 1 leaves two things unsaid

§12.1.2 point 1 requires the DSN's own signing domain to be "aligned with the
recipient of the message that is being returned", the recipient being the `rt=`
of the returned message's highest `i=` signature. Two things it does not say.

**Which way the relaxed match runs.** §9.4 is directional — labels come off the
left of the *address* domain — but §12.1.2 does not name §9.4 or say which of
the two values being compared here is the address. Perl, Python and Go take the
§9.4 direction, treating `rt=` as the address: `d=` may equal the delivery
domain or be a parent of it (`d=example.com` for `rt=<user@mail.example.com>`),
never a child of it. Nothing legitimate needs the other direction — a system
with a dedicated bounce domain signs as its organizational domain and puts the
bounce *address* on the subdomain, so the subdomain shows up in `mf=`, not in
`d=`.

**That `d=` has to have been verified first.** Point 1 compares a signing
domain, and anyone can write `d=`; on an unverified signature the comparison
proves nothing. §12.1.2 opens with "When a system receives a DKIM2 signed DSN",
which implies the DSN has already been verified as a DKIM2 message by the
normal inbound path, but the section never says so where it matters. These
implementations verify the DSN's own signature as part of §12.1.2 and compare
only a `d=` they have proved. A DSN carrying no DKIM2-Signature at all is
reported as such rather than failed, since the section scopes itself to signed
DSNs and a receiver still handling legacy bounces has to be able to tell.

**Recommendation to spec:** state that the point 1 comparison uses the §9.4
relaxed match with `rt=` as the address domain, and that it applies to the
signing domain of a DSN signature that has itself been verified.

---

## 20. A failed undo has to be an error, not a warning

Python's `undo_message_instance` checked the reconstructed state against the
target instance's hashes and, on a mismatch, printed `WARNING: Body hash
mismatch after undo!` to stderr and returned the message anyway. Go's `Undo`
already errored on the same condition, and Perl checks it in the Verifier
rather than in `undo`, so this was Python-only — and it is the same fail-open
shape as the C duplicate-algorithm check in note 14: the code noticed, and the
caller carried on regardless.

What it cost: `dkim2dsn.propagate` catches a reconstruction failure to fall
back to returning header fields only. Because the mismatch never raised, that
fallback never fired, and propagation shipped a returned message whose body did
not match the signature above it. The warning had been printing on every test
run for months.

Two things fell out of fixing it.

**The two failure modes are not the same.** §12.1.1's "null Recipe" — a present
`"b"` that is JSON null — is a hop *declaring* that the previous body cannot be
put back, and the right answer is to return the header fields alone. A
reconstruction that simply came out wrong is a defect, and the right answer is
to refuse: there is nothing truthful to send. Both surfaced as one
`ValueError` in Python and as one error in Go, so both now have their own
signal (`dkim2undo.Unrecoverable`, `dkim2.ErrUnrecoverable`) and propagation
answers only the first with headers-only.

**Dropping the body is not enough — the instance goes too.** When the
Forwarder's hop comes off without being undone, its Message-Instance has to go
with the signature that covered it. Leaving it puts an instance above the top
remaining signature, which is §11's "is not signed" PERMERROR for whoever
receives the propagated DSN. Perl got this for free (its `undo` removes the top
instance before applying Recipes); Python and Go both needed it added.

Worth noting for anyone building test vectors: Python's signer cannot emit a
Recipe at all (`sign_message` computes an instance from one message state, with
no previous state to diff against — Perl has `calculate($cur, $prev)` and Go
has `ComputeDiff`). So a Python-built "forwarder modified the body" fixture is
not reconstructable by anyone, which is exactly what the warning had been
reporting all along.

---

## 21. An outbound signer must exempt the instance it is about to sign from §11

spec-06 §11: "there MUST NOT be a Message-Instance field with a higher m= value
than occurs in any DKIM2-Signature field" — `PERMERROR Message-Instance m=<x>
is not signed`. The Perl Verifier gained that check on 2026-08-26 (note: all
five verifiers already rejected the case; only the wording changed), with an
opt-out for the one party that legitimately holds such a message: the signer,
before its signature exists. The opt-out was wired into `Signer.pm` and
`Reflector.pm`. It was not wired into `bin/dkim2-milter.pl`, the daemon that
actually signs list mail on mail.dkim2.com, which verifies the upstream chain
before extending it.

The failure was invisible for two weeks because it needs a *signed* upstream.
A list post from a non-DKIM2 sender arrives with no DKIM2-Signature at all, so
the milter skips the pre-sign verify and originates `i=1` — and every smoke test
injected exactly that. On 2026-09-10 Fastmail began signing, and the first
Fastmail post to `test@mailman.dkim2.com` left the box with Mailman's
`Message-Instance: m=2` and no `i=2`:

```
dkim2-milter: not signing <74512c17-...@app.fastmail.com>: upstream DKIM2 chain
  result=permerror (PERMERROR Message-Instance m=2 is not signed)
```

The receiver then reported the same PERMERROR, correctly — the message on the
wire really was malformed. Two things worth carrying forward:

**The §11 check is a receiver's rule, and a signer's input is not on the wire
yet.** Any design where the party that *records* a change (here Mailman and
Sympa, which compute their own `m=2` with a Recipe) is separate from the party
that *signs* it (the MTA's milter) hands the signer an unsigned top instance by
construction. A signer that pre-verifies the chain has to accept `top_mi ==
top_signed + 1` as its own work item, while still requiring every existing
signature to verify and the unsigned instance to match the content and undo
cleanly — the opt-out must not become a way to launder a broken chain.

**Test the signed-upstream path explicitly.** A list pipeline has two distinct
outbound paths — originate (`i=1`, no upstream) and extend (`i=n+1`, upstream
verified) — and only the second exercises the pre-sign verify. The deployed
script had no automated test at all; `perl/t/milter-script.t` now drives it over
a real milter socket for both paths plus a corrupted-upstream refusal, and
`deploy/dkim2-list-smoke.sh` injects a DKIM2-signed message through each live
list and requires `i=1..2`.

---

## 22. Chain walk without rebuilding; keys looked up from the end of headers (C-specific)

**What changed:** `dkim2_do_verify` used to check the Message-Instance chain
(§10.7) by literally rebuilding each earlier message: apply the top MI's
Recipes to the body and header array, hash, repeat. That walk is still there
(`undo_walk` in `dkim2_verify.c`; `ctx->undo_walk`, `dkim2verify
--undo-walk`) as the reference, but the default is now the planned walk in
`dkim2_plan.c`:

- **Body**: each instance's body is a list of segments, runs of lines of the
  current body or runs of one shared table of Recipe literal lines. Below the
  top (`[1, ∞)` of the current body), each list is the one above composed with
  that MI's body Recipe. An MI with no body Recipe shares the list above it.
  The current body is then read **once**, in chunks cut anywhere, and each
  line goes to the digest of every distinct list holding it. Trailing blank
  lines (§6.1) are a held-back count per digest, carried across body lines and
  literals alike.
- **Headers**: fields are grouped by lowercase name once. Per instance, each
  name has a segment list over [received fields | literal values] that is
  shared while unchanged, and a hashed value is canonicalised once.
- The milter now feeds body chunks to the plan as they arrive (plan made in
  `cb_eoh`), so it checks every instance's body hash without keeping the
  body. Before this it kept only the top body digest and skipped inner body
  hashes altogether. The CLI keeps the body only for the fallback below.

**Same verdicts, same texts.** `tests/test_plan` (75 hand-built chains, every
two-chunk split and byte-at-a-time) and `tests/test_plan_corpus` (the Perl
fixtures and the 1584 captured Mailman/Sympa messages, each also with one body
byte and the Subject changed, 4777 in all) compare per-instance hashes, Recipe
errors and verdict text with the undo walk: no differences.

**Things the plan has to copy from this walk exactly:**

- **Copy ranges are bounded by every line of the body they apply to,
  trailing blank lines included** (`split_lines` counts them). So a copy into
  trailing blank lines is *not* an error in C. An implementation that bounds
  by the canonical body (trailing blanks dropped) would reject such a Recipe.
  Perl used to be the one that did (2026-10-18); it now counts trailing
  blank lines too, so all five verifiers (C, Go, Python, JS, Perl) agree. No
  real mail hits it. Spec-06 §5.2 does not say; worth a line in the draft.
- The undo walk applies the header Recipe to the content fields only:
  `Message-Instance` and `DKIM2-Signature` are not among them. A Recipe key
  `message-instance` therefore never changes the MIs the walk checks (a copy
  of one is out of range, a literal adds an unhashed field), so the plan needs
  no fallback for it.
- Keys are matched case-sensitively against lowercased field names. A
  mixed-case key matches nothing and adds fields; keys differing only in case
  apply in turn. Field names of 128 bytes or more are never matched.
- **Not modelled**: a current body whose last line has no terminator, copied
  and followed by a literal, then has *another* Recipe applied. The rebuilt
  body has the two as one line, so line numbers below differ.
  `dkim2_plan_check()` returns 1 and the caller runs the undo walk (on
  `ctx->body`; the milter, which has no body, falls back to the digest-only
  walk it used before). SMTP bodies always end in CRLF.

**Prefetch** (`dkim2_prefetch.c`): at end of headers every distinct
`selector._domainkey.domain` the signatures name (implemented algorithms only)
is looked up in a detached thread (`res_ninit`/`res_nquery` each). A signature
check waits for its answer until 5 s after the query was sent. A definitive
answer (records, NXDOMAIN, NOERROR without TXT) is used. No reply, SERVFAIL or
any other failure means the ordinary synchronous lookup, so verdicts and
temperror texts are unchanged (`tests/test_prefetch`, fake resolvers). Not
done when keys come from `dns.json` / `dkim2_dns_override`.

**Measured once (macOS, M-series):** over the captured corpus plus the
fixtures (4777 messages), the chain walk alone took 0.120 s (undo) vs 0.114 s
(planned), and the whole verify 0.65 s vs 0.63 s. List mail is small, and
hashing each distinct list costs what hashing each rebuilt body did; the gain
is in not building copies, and in the milter not needing the body.
`chain-hop6-unchanged-re-sign.eml` (6 signatures, 5 distinct keys, live DNS):
0.37–0.71 s with synchronous lookups, 0.08 s with prefetch.

**Body in runs, not lines (2026-10-18).** The pass no longer handles the body
line by line. Between segment boundaries a run of lines is hashed straight
from the caller's buffer; LFs are only counted (64-byte blocks, vectorised)
to find where a segment starts or ends, and only the blank lines ending a run
are found, backwards. Bytes already CRLF-normal (`dkim2_crlf_clean`) are not
copied; the milter keeps only a partial last line between chunks. When two
or more digests take the same run they take it 128 bytes each in turn:
interleaved that finely, two SHA-256s overlap in the CPU (10 MB body, two
lists: 5.2 ms, against 6.1 ms one after the other and 5.7 ms for plain
`2 x SHA-256`). Most of the old cost was not the pass, though: `eml_parse`
normalised the file byte by byte, then hashed the whole body with SHA-256
*and* SHA-512 for a digest the verifier never reads when it has the body
(it now passes NULL), then copied it. It now reads the header block, then
the body into its own buffer (copied again only if it needs normalising):
14 ms to 1.3 ms on 10 MB. Verify of the xbench `big-10` message: 20 ms to
6 ms; `big-50`: 93 ms to 33 ms.

The streaming body hasher (milter) was rewritten on the same lines and a bug
fell out: a lone CR emitted its CRLF at once instead of holding it back, so a
body ending `"\r\r"` or `"\r\r\n"` hashed one CRLF too many.

## 23. Draft -07 (2026-10-18): rulings and what the matrices turned up

All five implementations moved to draft-ietf-dkim-dkim2-spec-07 together
(contract: `docs/superpowers/specs/2026-10-18-dkim2-spec-07-design.md`).
Rulings made during that work, which every implementation and harness
follows:

- **";;" in a tag-list is a syntax error** (-07 §8: every tag-spec needs a
  tag-name). `PERMERROR: DKIM2-Signature i=<x> syntax error` /
  `Message-Instance m=<x> syntax error`.
- **Every Recipe error is "contains invalid JSON".** JSON syntax, a
  duplicate key (including two keys equal ignoring case), an unknown, missing
  or second step key (the -06 `"b"` step is now unknown), `"h": {}`, bad copy
  ranges (past the end, overlapping, descending) and bad `"u"`/`"d"` literals
  all give `PERMERROR: Message-Instance m=<x> contains invalid JSON`. The
  browser verifier's old "has a malformed Recipe" is gone.
- **An absent `r=` means no change**: state m−1 is state m; differing hashes
  then show as a FAIL hash mismatch on the lower instance.
- **Turscar `algorithm_only_future`** (a signature whose only `s=` item uses
  an unknown algorithm) is a PERMERROR here (a local check with no -07 text),
  where the vector expects another reject state. Every runner gates on
  accept/reject; the JS runner records the contract state explicitly.
- **No DKIM2 header fields at all** is result `none` with no error string
  (Perl keeps the informational detail "no DKIM2-Signature headers found").
- **A propagated DSN's From** is rewritten to
  `MAILER-DAEMON@<forwarder domain>` (Perl: `postmaster@`) when it is not
  Authentic for the forwarder, which signs it as a new `i=1`.
- **Perl milters reply `550 5.7.1 <reason>`** when they refuse to sign a
  message that carries an upstream DKIM2-Signature (-07 §12 MUST NOT sign,
  §13 MUST NOT send), including local-policy refusals such as an unsigned
  null body Recipe without the option. Without an upstream signature the
  message is still delivered unsigned. The C milter does the same (it
  rejected every refusal until fix round 1).
  Deployment note in `deploy/SERVER.md` and the operator guide.
- **Stock Mailman cannot rewrite From in code**: DKIM2 lists on that route set
  `dmarc_mitigate_action=munge_from` and `dmarc_mitigate_unconditionally=True`.
- **Exploded hint header**: `X-DKIM2-Exploded: yes`, added by Mailman and
  Sympa to every distribution copy, consumed and deleted by the signing
  milters (Perl and C), which set `f=exploded` above `i=1`.

What the cross-implementation runs found:

- **C did not blank `s = sel:alg:sig`** (FWS between the tag name and `=`).
  `blank_sig_values` looked only for `s=`, so the signing input kept the
  signature bytes and every such signature failed. Turscar's
  `tags_whitespace`, broken upstream until dkim2tests a382236 (it had an empty
  `s=` value at 9c48edf, so every runner skipped it), exposed it once fixed.
  Fixed in `dkim2_verify.c`, regression test in `tests/test_verify.c`; the
  `tags_whitespace` skip is gone from all five runners.
- **Error strings for i=/m= numbers are now one wording in all five**
  (they differed after the first -07 pass). A missing `i=`:
  `PERMERROR: DKIM2-Signature i= tag=i missing`; one that is not a positive
  integer: `... i=<as written> syntax error`; a signature's malformed `m=`:
  `... i=<i> syntax error`; a Message-Instance's: `Message-Instance
  m=<as written> syntax error`; out of range: `DKIM2-Signature i=33 exceeds
  the maximum chain length of 32`, `DKIM2-Signature i=2 m=4294967297 exceeds
  the maximum chain number of 100`, `Message-Instance m=101 exceeds ...`; a
  duplicate `m=`: `Message-Instance m=1 appears more than once`.
  `util/negative-vectors.sh` requires exactly one string per vector.
- **RESOLVED (Ruling 19): From at m=1 against i=1 when From changed before
  the first signature.** The first contract C5 paired the From at state 1
  with signature i=1. For a Message-Instance-only chain, as Mailman and the
  stock-Mailman wrap milter produced for a post from a sender that does not
  sign DKIM2 (unsigned `m=1` with the author's From, the list's `m=2`
  rewriting From, the list signing `i=1` over `m=2`), every signer signed and
  every verifier then rejected it with `i=1 matching From is not authentic`.
  -07 §11 compares i=1 with the From "not altered since ... the i=1
  DKIM2-Signature field was created". C5 now checks the From in effect when
  each signature was made: state m(i=1) against i=1, and state m(i) against
  i when an instance in (m(i-1), m(i)] replaced From. A From replaced
  before any signature covered it is never checked (-07 §13.3 leaves that
  original-form check to the receiver as an optional assessment). All five
  verifiers implement it; `util/negative-vectors.sh` has
  `positive-control-ingress-from-rewritten` and
  `from-not-authentic-at-signed-state`.
  Independently (Ruling 17), Mailman, Sympa and the Perl outbound milter now
  send an unsigned post as a single `m=1` over the copy as sent, with a
  Recipe back to the post as received; the Perl reflector restarts at `m=1`
  too. Both shapes verify under the corrected C5.
- **The charset corpus captures are -06 list mail** (`"b"` steps, author
  From) and fail -07; they must be recaptured after the -07 deploy
  (`util/charset-corpus.sh --stage lists`). Python's `test_plan_corpus.py`
  tolerates those two errors and Perl's `t/lib/ChainPlanReference.pm` stops
  at an instance that does not parse until then.
- `util/croessner-verify.sh` (network, his daemon pinned to -06) was not run.

---

## 24. Implementations behind Perl: C9 multi-fault order (2026-10-20)

Mail::DKIM2 0.25 (Perl) implements the contract's C9 additions, settled with
Bron on 2026-10-20 (docs/superpowers/specs/2026-10-18-dkim2-spec-07-design.md):
- **§14.2:** structure before content, in a fixed sequence a..h. Then each
  Message-Instance's content by ascending m=, then each signature's.
- **Lowest duplicate:** a number given twice is reported by its lowest value.
- **Missing m=:** "PERMERROR: Message-Instance m= tag=m missing".
- **§14.7:** every header hash (in h= order) before any body hash.

**Ported to Python, Go, C and the browser JS on 2026-10-20:** see 25.

## 25. Implementations behind Perl: hashes before signatures (2026-10-20)

Mail::DKIM2 0.26 (Perl) checks the Message-Instances before the signatures,
C9 as revised with Bron on 2026-10-20
(docs/superpowers/specs/2026-10-18-dkim2-spec-07-design.md): §14.2
structure, each Message-Instance's content, the §14.7 walk, and only then
each DKIM2-Signature's content, §14.3 to §14.6, and §14.8. A hash mismatch
is the primary error over any timestamp, custody, key or signature error, and
no key is fetched for a message whose instances fail.

**Ported 2026-10-20 (branch c9-port-0.26):** Python, Go, C and the browser
JS now follow this order, and 24's §14.2 structure sequence with it. Keys
are still prefetched at the end of the headers (Bron: keep the DNS overlap
with the body); only using them waits for the walk. Step a now has a
contract string, Perl's: "PERMERROR: more than 32 Message-Instance fields"
(then DKIM2-Signature); Go, C and JS had no count check. Step g's "signed"
means any signature's m=, not the top one's (Go and C had it wrong).
util/negative-vectors.sh pins all of it with 18 new vectors (16 multi-*,
2 too-many-*-fields): 420/420 agree. perl/bin/validate.pl now runs the
whole message through the Verifier first, so its primary error is the
library's, not its own walk's.

Review of the ports (security, correctness, performance, API) found no C9
error but a shared hole: Python, Go, C and JS prefetched a key for every
selector of every signature, so a message naming thousands of selectors
started thousands of DNS queries. All four now match Perl's $PREFETCH_MAX:
at most 8 lookups, top signature first, anything else looked up only if
needed; Go and C also start the prefetch only after the structure check.
Python also raised on a 4301-digit i=/m= or t= and on deeply nested
Recipe JSON (the other four already returned a clean result).

## 26. Draft -08 port (2026-10-28)

C follows docs/superpowers/specs/2026-10-28-dkim2-spec-08-design.md (D1-D10,
D13); it has no DSN generation or Provisionally Verified check, so D11/D12
do not apply (TODO-dsn.md updated). Tests: tests/test_spec08.c, sharing
tests/spec_harness.h with test_spec07.c.

- **D1:** Auto-Submitted and VBR-Info are hashed.
- **D10:** tagparse() keeps tag names as written and matches exactly, so an
  uppercase tag is unknown. A Recipe key with an ASCII capital is invalid
  JSON; duplicate keys compare exactly, found by sorting.
- **D6:** dkim2_recipe_parse_ex() runs every whole-document check first
  (UTF-8 and no NUL, no fraction/exponent, no lone surrogate, nothing after
  the value, keys), then reports the first bad step as
  `Recipe b[n]` / `h.<name>[n]` / `h.<name>` (`\xHH` escaping). cJSON_Parse
  used to accept trailing text after the value; it no longer does.
- **D2:** one list parser for h= and s=: a single copy of the tag that the
  items point into, plus one index array sorted for duplicates, so an s= of
  thousands of "|" groups costs three allocations and n log n compares;
  more than 8 items is refused before any prefetch or lookup. Every item
  value (any algorithm) must be padded base64. The signing input blanks
  only the values, by walking the `s` tag-spec (exact name), not by
  searching for "s=".
- **D3/D4/D8:** dkim2_combine() is shared by signatures and hashes. An
  absent key is now the item's PERMERROR, not skipped. mldsa44 is unknown.
  A body hash of the wrong length is a mismatch (was C's own "bad body
  hash" PERMERROR).
- **D5:** timestamp, custody and From Authentic errors are FAIL.
- **D7:** "is malformed" comes from the key-record parser (Ed25519 not 32
  octets, RSA that does not load or is under 1024 bits).
- **D9:** dkim2_verify_result_t.fully_verified; the CLI prints "not fully
  verified" on such a PASS.

util/negative-vectors.sh with VERIFIERS="c python perl": 339/339. Unit tests
pass under ASan+UBSan. Turscar: 32/32 gated, 10 known divergences.

## 27. Draft -09 port (2026-11-03)

C follows docs/superpowers/specs/2026-11-03-dkim2-spec-09-design.md (E1-E7,
and E3.4 for the signer). Tests: tests/test_spec09.c; c/dkim2-spec.txt is
now the -09 text, and the "-08 §" pointers read "-09 §" (no section moved).

- **E1:** no DKIM2 fields is NONE with "NONE: No DKIM2 header fields found";
  the CLI prints it like any other result.
- **E2:** "has a null recipe" is checked in mi_content_error, right after
  each instance's own Recipe checks. In outbound mode (signer gate, milter
  sign modes) an instance above every validly-numbered signature's m= is
  skipped; "validly numbered" includes a signature that did not parse but
  has a usable i= and m= (fake-cover-unparseable now refuses with the null,
  as Perl and Python do). The gate signs over this hop's own null;
  allow_null_body_recipe (struct field, --allow-null-body-recipe, milter
  config) is a no-op that warns when set true. fully_verified is 1 exactly
  for a PASS; the CLI's "not fully verified" line is gone.
- **E3:** dkim2_from_classify() (list / not a mailbox / literal), then
  downward, upward, and the Domain Policy Record, looked up lazily and
  cached per verification (at most one entry per signature). The signer's
  dkim2_from_authentic() ran the same pair check (E3.4) and added the policy
  reason after "From header field is not Authentic for d=<d>: ". Revised
  E3.4 (2026-11-03): the signer looks no policy up; the upward match asks
  dkim2_sign_config_t.parent_from (dkim2_parent_from_list for dkim2sign
  --parent-from and the milter's repeatable parent_from=), NULL refuses,
  and the refusal is the plain text again.
  dkim2_from_domain() now skips over a "[...]" literal, so an IPv6 literal's
  ':' no longer reads as a group.
- **Record source:** a new multi-record hook, dkim2_dns_txt_hook, which
  dkim2_dns_json_load() installs (it used to set dkim2_dns_override). Key
  names fall through to the old one-record override and live DNS as before;
  policy names (_domainkey.<dom>) are answered from dns.json alone. Live
  lookups use a 64 KB answer buffer (any DNS message), and key and policy
  records go through one tag-list scanner with no fixed tag table: repeats
  are found by sorting, trailing WSP is trimmed in one backward pass. (The
  old key parser refused a record of more than 64 tags as a syntax error.)
- **E4:** a key record whose first tag is v= other than DKIM1 is dropped
  before counting; none left is "does not exist".
- **E5:** RSA under 1024 bits is "too short" (was "is malformed").
- **E6:** "is duplicated", lower-case "recipe <path> is invalid", "mf= and
  d= do not match", and "i=1 has an exploded flag" (dkim2_sig_parse_err,
  after the tag checks and before the duplicate Selector).

util/negative-vectors.sh with VERIFIERS=c: 131/131. util/signer-gate.sh
with c in SPEC09_SIGNERS: 50/50 (200/200 with all four signers). Unit tests
pass, also under ASan+UBSan.

## 28. Lines that are not header fields (CVE-2026-129847, 2026-11-16)

Reported against Perl 0.34 (fixed in 0.35, 9fe0b7d); C had the same hole.
A header-section line that is not a field -- no colon ("NoColonHere"), WSP
in the name ("Sub ject: x"), an empty name (":Empty: x"), or a first line
starting with WSP (" Subject: evil", a continuation of nothing) -- was in
no Message-Instance header hash: the planned walk skipped a line with no
colon, so C ACCEPTED a signed message with "NoColonHere" added; the other
forms failed as a header hash mismatch (the wrong primary error).

- **Field test:** dkim2_header_field_malformed() (dkim2_header.c): a name
  of 1+ octets that are not WSP, CR, LF or ':', then optional WSP (RFC
  5322 obsolete syntax; never a fold), then ':'. Same rule as Perl's
  `^[^\s:]+[ \t]*:` (malformed-header-folded-colon.eml).
- **Parser:** eml_parse no longer drops a header-section line shorter than
  three octets (an empty first line, a one- or two-octet last line with no
  CRLF): every line is kept, so the check sees it.
- **Verifier:** structure_error() checks it before C9 step a, when the
  message has any DKIM2 field (parsed or not): "PERMERROR: malformed header
  field". No DKIM2 field stays NONE. Every entry point (CLI, library,
  milter, signer gate) goes through structure_error.
- **Signer:** dkim2_do_sign() refuses first, chain or not, gate skipped or
  not: "not signing: malformed header field".
- **Same class, found here:** a DKIM2 field written with WSP before its
  colon ("DKIM2-Signature : junk") was excluded from hashing as a DKIM2
  field (-09 §6.2 strips the WSP) but not collected as one
  (dkim2_ctx_collect and the milter's cb_header compared the untrimmed
  name), so it was ignored entirely and the message PASSed. Both trim the
  name now, as hashing does.

Tests: tests/test_malformed_header.c, one case in tests/test_milter.c.
util/negative-vectors.sh with VERIFIERS=c: 138/138, the five
malformed-header vectors with the exact primary error.

The two other reports against Perl 0.34 have no C analogue: tagparse()
is a single forward pass with a linear trim (CVE-2026-129848: values with
640000 internal " \r\n" runs, 9.6 MB of header, verify in 0.04s, scaling
linearly), and every per-level loop is bounded by DKIM2_MAX_CHAIN_LENGTH
because dkim2_ctx_add_field keeps no field past the cap (CVE-2026-129849).

## 29. Local limits: 64 KB header fields, 100 recipients (2026-12-11)

Local policy, not the draft's (Perl 0.37 did it first). Both constants are
in dkim2_header.h beside DKIM2_MAX_CHAIN_LENGTH and DKIM2_MAX_SIGNATURES.

- **DKIM2_MAX_FIELD_LENGTH 65536:** a field's octets from its name through
  the last octet of its last line, folds included, the ending line break
  not (dkim2_header_field_too_long; a bare LF, as the milter gets folds,
  counts as the CRLF it is sent as). Any field counts.
  - Verifier: structure_error(), straight after the malformed-field check
    and before C9 step a, so before numbering, gaps, hashes and the
    prefetch (which only starts once dkim2_structure_check passes):
    "PERMERROR: header field too long". No DKIM2 field stays NONE.
  - Signer: "not signing: header field too long", straight after the
    malformed-field refusal; and "not signing: DKIM2-Signature would be
    longer than 65536 octets" when "DKIM2-Signature: " + the value it made
    (C never folds it) is over the limit.
  - C makes no Message-Instance with Recipes (the signer's instance has no
    r=), so the generator's null-body fallback has nothing to apply to.
- **DKIM2_MAX_RECIPIENTS 100:** an rt= with more items is "PERMERROR:
  DKIM2-Signature i=N has more than 100 recipients", from
  dkim2_sig_parse_err after every syntax error (C reports them first, the
  rt= paths and s= base64 included), the missing tags and the i=1
  exploded flag, and before the duplicate Selector and the 8-item limit
  (the same place relative to those as in Perl). The signature does not parse, so it is on bad_list and no key
  is ever fetched for it. The signer refuses more than 100 envelope
  recipients: "not signing: more than 100 recipients".

Tests: tests/test_limits.c. Shrunk to fit: test_strictness's "too many s=
items" case (4000 items, ~108 KB, now 2000), test_header's big-format case
and test_spec07's long-rt= case (now 100 recipients; the >64 KB signing
input is reached by signing two ~58 KB signatures in a chain).
util/negative-vectors.sh with VERIFIERS=c: 146/146.

## 30. Draft -11 port (2026-12-18)

Tests: tests/test_spec11.c, which also runs every case in
../vectors/spec-11.json with both chain walks. c/dkim2-spec.txt is the -11
text. The "-09 §" pointers read "-11 §"; -09's §3.4 to §3.8 are §3.5 to §3.9.

- **nistp384-sha384 (§3.4):** dkim2_crypto.c converts between OpenSSL's DER
  signature and the 96-octet r||s. A value of any other length is "incorrect
  signature". A k=nistp384 record's p= must be the 97-octet uncompressed
  point, and OpenSSL must accept it as on the curve; anything else "is
  malformed". dkim2_do_sign picks the algorithm for a P-384 key.
- **localpass (§13.1, §14.2):** DKIM2_LOCALPASS is the last value of
  dkim2_status_t. The verifier takes the domains whose Null Recipes this
  receiver accepts in ctx->accept_localpass (exact match, ASCII case and one
  trailing dot ignored). The Null Recipe rule is decided last:
  mi_content_error collects the signed instances with a Null Recipe, and
  every other check runs first, so any other fault is the one reported.
  - Each Null Recipe's domain is listed: DKIM2_LOCALPASS, "Message-Instance
    m=<x> has a null recipe", x the lowest instance with one.
  - Otherwise: DKIM2_PERMERROR, "PERMERROR: Message-Instance m=<x> has a
    null recipe", x the lowest instance whose domain is not listed.
    dkim2_verify_result_t.null_refused_m and null_refused_domain hold x and
    that domain.
  - ctx->accept_any_localpass accepts every domain. It is for report tools;
    the CLIs and the milter configuration have no switch for it.
  The list comes from dkim2verify --accept-localpass, dkim2sign
  --accept-localpass (dkim2_sign_config_t.accept_localpass) and the
  milter's accept_localpass= lines, which apply in both modes.
  dkim2verify exits 0 for a pass and for a localpass, and prints either
  only with -v ("LOCALPASS: Message-Instance m=<x> has a null recipe").
  The signer gate signs over a pass or a localpass, and refuses the
  PERMERROR with "not signing: upstream DKIM2 chain result=permerror
  (PERMERROR: Message-Instance m=<x> has a null recipe), set by <domain>".
  The verifying milter reports dkim2=localpass and accepts, or reports
  dkim2=permerror and rejects 550 5.7.1 as for any PERMERROR.
  fake-cover-unparseable.eml is refused for its signature's syntax error,
  which is found before the Null Recipe rule runs.
- **From rule (§11.2, §14.8):** checked at the end of check_from_authentic,
  after every Authentic From check. The signer's check is in from_refusal.
- No DSN code here, so nothing sets accept_any_localpass outside the tests.

## Spec Quality Issues

These are ambiguities and gaps in draft-ietf-dkim-dkim2-spec-04 that caused
implementation mistakes. Recorded here as input for future spec revisions.
The ratio of genuine spec issues to implementation sloppiness is roughly 4:3 —
worse than expected for a new protocol seeking broad adoption.

---

### S1. Trailing semicolon MUST be normative, not optional

**ABNF as-is:** `tag-list = tag-spec *(";" tag-spec) [";"]` — trailing `;`
is shown as optional.

**Reality:** Every implementation (Python, Perl, C) appends a trailing `;`
unconditionally. Because §8.5/§9.5 canonicalization retains `;` but deletes
whitespace, a verifier that omits the trailing `;` when reconstructing the
blanked signature produces a different canonical string than was signed:

```
# Signed by all implementations:
dkim2-signature:i=1;m=1;...;s=sel:alg:;\r\n
# Verifier without trailing ";":
dkim2-signature:i=1;m=1;...;s=sel:alg:\r\n   ← will not verify
```

**Recommendation:** Add a normative statement: "Implementations MUST include a
trailing semicolon after the final tag in every tag-list. Verifiers MUST
preserve the trailing semicolon when reconstructing the signing input."

---

### S2. `ed25519-sha256` semantics are not specified

**Gap:** The spec names the algorithm `ed25519-sha256` but does not explain
what the `-sha256` component means. EdDSA/Ed25519 in its standard form
(RFC 8032) operates directly on raw data with its own internal hashing. It
is not obvious that the signing input must be pre-hashed.

**Reality:** Both Python and Perl pre-hash the signing input with SHA-256 and
then pass the 32-byte digest to the PureEdDSA primitive. Our C implementation
initially passed raw data, producing signatures that no other implementation
could verify.

**Recommendation:** Add to §3.x: "For `ed25519-sha256`, implementations MUST
compute SHA-256 of the signing input and pass the resulting 32-byte digest to
the Ed25519 signing or verification primitive."

---

### S3. §5.2 and §8.5 define two similar but different canonicalizations — not clearly flagged

**Gap:** §5.2 (header hash) collapses runs of whitespace to a single space.
§8.5 (signing input) deletes ALL whitespace characters. These two rules are
described in separate sections several pages apart with no cross-reference or
warning. The natural implementation mistake is to write one function and use
it for both purposes.

**Recommendation:** Add a caution note in each section: "Note: the whitespace
handling here differs from §X.Y. §5.2 collapses WSP to a single space;
§8.5 deletes all WSP entirely." A side-by-side example would also help:

```
Input:  "Subject:  Hello  World  \r\n"
§5.2:   "subject:Hello World\r\n"   (WSP collapsed)
§8.5:   "subject:HelloWorld\r\n"    (WSP deleted)
```

---

### S4. §5.2 leading whitespace stripping is easy to miss

**Gap:** §5.2 requires stripping leading and trailing whitespace from header
values, but this is listed alongside other steps without emphasis. The leading
space after the `:` (e.g. `"Subject: Hello"` → value is `" Hello"`) must be
stripped before collapsing internal whitespace.

**Reality:** Our C implementation stripped trailing CRLF but not the leading
space after the colon. Python correctly does `value.lstrip(" \t")`.

**Recommendation:** Add a concrete worked example to §5.2 showing the full
sequence of transformations on a multi-word, multi-line header value.

---

### S5. Same-name header bottom-up ordering is underspecified

**Gap:** §5.2 says that when multiple headers share the same name, they are
ordered bottom-up (reverse arrival order). However:

1. The interaction with the alphabetical sort is not stated. Must you sort by
   name first, then arrange same-name groups in bottom-up order within each
   group? (Yes, but this is not explicit.)
2. "Bottom-up" is relative to the email as stored, where headers appear in
   arrival order top-to-bottom. Implementers who read "descending" as
   "descending by field name" rather than "descending by position" will get
   this wrong.

**Recommendation:** Show a worked example with two `Authentication-Results`
headers and specify the exact canonical ordering.

---

### S6. Ascending m=/i= order in signing input conflicts with email storage order

**Gap:** §8.5 requires Message-Instance headers in ascending m= order and
DKIM2-Signature headers in ascending i= order. However, email stores these
headers newest-first (prepended at each hop), so the natural iteration order
is descending. The spec does not call out this inversion.

**Recommendation:** Add a note: "Note that DKIM2-Signature and
Message-Instance headers typically appear in a message in descending order
(each hop prepends its header). Implementations MUST explicitly sort into
ascending order before constructing the signing input."

---

### S7. Which MI headers are in scope for a given signature is not precisely stated

**Gap (currently under investigation):** The spec says the signing input
includes Message-Instance headers, but it is not unambiguous about the exact
set:

- Does it include the MI header whose m= value matches the signature's m= tag?
- Does the signer include the NEW MI header it is about to create, or only
  MI headers that existed before signing started?

The Perl signer includes only MI headers already present in the email at the
time of signing (none, for the originator). The Perl verifier includes the MI
header with m= ≤ the signature's m= value (which includes the new one). If
these two sets differ, the signer and verifier build different signing inputs.

**Recommendation:** Specify explicitly: "The signing input includes all
Message-Instance headers with m= ≤ the m= value in the DKIM2-Signature header
being constructed. For a signature that creates a new MI, the new MI header
itself MUST [or MUST NOT] be included."

---

### S8. No worked end-to-end examples

**Gap (meta-issue):** The spec describes each algorithm step individually but
provides no worked example showing a complete message going through signing and
verification with all intermediate values (header hash input, body hash input,
signing input bytes, encoded signature). Such an example would function as a
test vector and would have caught most of the above issues before
implementations were written.

**Recommendation:** Add an appendix with a minimal worked example: a 3-header
message, fixed timestamp, known key, showing every intermediate value.

---

## Summary table

| # | Issue | Status | Severity |
|---|-------|--------|----------|
| 1 | Trailing semicolon in tag-values | Fix needed in verifier (use raw bytes) | Critical for interop |
| 2 | Verifier reconstructs instead of using raw bytes | Fixed | Critical for interop |
| 3 | Timestamp check blocks test emails | Fixed (--ignore-timestamps) | Low (test infra) |
| 4 | Dangling pointer after taglist_free | Fixed | Critical (correctness) |
| 5 | addr_domain off-by-one | Fixed | High (correctness) |
| 6 | C_IN/T_TXT not on macOS | Fixed | Platform (macOS) |
| 7 | libmilter sm_os.h location | Fixed | Build (macOS) |
| 8 | MAIL FROM angle bracket handling | Partially fixed | Medium |
| 9 | CLI verifier missing envelope data | Workaround (skip check) | Medium |
| 10 | Signature vs hash mismatch diagnostics | Documenting | Low |
| 11 | Ed25519/RSA asymmetric failure modes | Resolved (was key issue #13) | High |
| 12 | eml_parse whole-file buffering | TODO | Low (performance) |
| 13 | Perl test keys were ephemeral random | Fixed (static keys from keys/) | Critical for interop |
| 14 | Folded base64 hash compared as string | Fixed (compare decoded bytes) | High (correctness) |
| 15 | 8bit DSN downgraded 8→7 breaks signatures | Mitigated (Postfix config) | High (correctness) |
| 16 | Leading WSP stripped before unfolding | Fixed (`in_wsp = 1`) | Critical for interop |
| 17 | NULL holes crash multi-field recipe undo | Fixed (skip holes) | Critical (crash) |
| 18 | §11.9 replay detection unimplemented | Won't do (scale) | Conformant (SHOULD) |
| 20 | Failed undo returned the message with a warning | Fixed (Python raises) | High (fail-open) |
| 21 | Outbound milter applied §11 PERMERROR to its own unsigned m= | Fixed (`allow_unsigned_mi`) | Critical (list mail left unsigned) |
| 22 | Chain walk rebuilt every message; keys looked up one by one | Planned walk + prefetch (undo walk kept as reference) | Performance; milter now checks inner body hashes |
| 23 | -07: `s = ...` not blanked (C); local-check wording differed; From at m=1 vs i=1 on MI-only chains | All fixed (C blanker; one wording; C5 Ruling 19) | Critical (was: Mailman posts from outside authors failed -07) |
| S1 | Trailing `;` should be normative | Spec issue | Critical for interop |
| S2 | `ed25519-sha256` prehash semantics unstated | Spec issue | Critical for interop |
| S3 | §5.2 vs §8.5 WSP rules not cross-referenced | Spec issue | High |
| S4 | §5.2 leading WSP stripping easy to miss | Spec issue | Medium |
| S5 | Same-name header bottom-up order underspecified | Spec issue | Medium |
| S6 | Ascending m=/i= order conflicts with storage order | Spec issue | Medium |
| S7 | Which MI headers are in scope for a signature | Spec gap (open) | Critical for interop |
| S8 | No worked test-vector example in spec | Spec gap | High |
