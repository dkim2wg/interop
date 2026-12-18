# DKIM2 Interop Status Report

**Spec:** draft-ietf-dkim-dkim2-spec-11, with draft-ietf-dkim-dkim2-dns-04  
**Date:** 2026-12-18 (-11 upgrade on the `spec-11` branch, prod deploy and acceptance pending; -09 deployed and accepted on dkim2.com 2026-11-03; -08 deployed and accepted on dkim2.com 2026-10-28; earlier sections of this report date from 2026-05-01)  
**Audience:** DKIM2 Working Group participants, hackathon attendees

---

## Implementations

Four independent implementations exist in this repository:

| Language | Location | Signing | Verification | Notes |
|----------|----------|---------|--------------|-------|
| Python | `python/` | ✅ | ✅ | Script-based; reference for test vectors |
| Perl | `perl/` | ✅ | ✅ | `Mail::DKIM2`; streaming object API |
| Go | `go/` | ✅ | ✅ | Library + CLI; streaming, zero-copy body |
| C | `c/` | ✅ | ✅ | Low-level; libmilter integration included |
| JS | `deploy/www/verify/` | — | ✅ | Browser verifier, live at <https://dkim2.com/verify/> |

A fifth implementation (`hs/`) contains Hannah Stern's worked example signature
and key material used for interop testing, but is not a complete sign/verify
implementation.

---

## Spec sections implemented

Section numbers are -11's (-09's §3.4 to §3.8 are §3.5 to §3.9). All five verifiers (the four below plus the
browser JS verifier) implement every verifier row.

| Section | Topic | Py | Perl | Go | C |
|---------|-------|----|------|----|---|
| §5, §5.1, §5.2 | Recipes: `c`/`d`/`u` steps (`u` replaced -06's `b`); keys strictly lowercase, duplicates rejected; one bad step is `recipe <path> is invalid` | ✅ | ✅ | ✅ | ✅ |
| §6.1 | Body hash (SHA-256/SHA-512, simple canon) | ✅ | ✅ | ✅ | ✅ |
| §4, §6.2 | Header hash (sorted by name octets, canonicalized); Auto-Submitted and VBR-Info hashed since -08 | ✅ | ✅ | ✅ | ✅ |
| §7 | Relaxed domain match (asymmetric; A-labels; domain literals never match) | ✅ | ✅ | ✅ | ✅ |
| §8 | Tag=Value lists (tag-names case-sensitive and lowercase: an upper-case tag is unknown; duplicates and `;;` rejected) | ✅ | ✅ | ✅ | ✅ |
| §9 | Message-Instance header format, `h=` `\|` groups of `,` lists, `r=` (absent `r=` = no change) | ✅ | ✅ | ✅ | ✅ |
| §10 | DKIM2-Signature header format, i=/m= contiguity, n= ≤ 64 | ✅ | ✅ | ✅ | ✅ |
| §10.10, §12.5 | `f=` flags; `exploded` above i=1 (hint header `X-DKIM2-Exploded: yes`) | ✅ | ✅ | ✅ | ✅ |
| §11, §12.4, §14.8 | From must be Authentic (verifier check and signer refusal); one address, no domain literal; `d=` below the From domain allowed unless its Domain Policy Record says `f=strict` | ✅ | ✅ | ✅ | ✅ |
| §3.9 (dns-04 §6) | Domain Policy Record lookup (`_domainkey.<From domain>`), only for an upward match, in verifiers and signers | ✅ | ✅ | ✅ | ✅ |
| §3.8 | Key records: TXT with a `v=` other than DKIM1 ignored before the multiple-records check; RSA < 1024 bits `too short` | ✅ | ✅ | ✅ | ✅ |
| §12.3 | `nd=` imaginary hops | ✅ | ✅ | ✅ | ✅ |
| §12.8 | Signing input construction | ✅ | ✅ | ✅ | ✅ |
| §14.1–§14.8 | Exact -11 error strings (`STATE: text`), `NONE: No DKIM2 header fields found`, `i=1 has an exploded flag` | ✅ | ✅ | ✅ | ✅ |
| §14.3 | Timestamps: > 14 days old or > 1 day in the future is FAIL | ✅ | ✅ | ✅ | ✅ |
| §14.4 | Chain of Custody (mf=/d=, mf=/rt=, bounce d=/rt=, nd= checks; FAIL) and envelope exact match | ✅ | ✅ | ✅ | ✅ |
| §14.5, §14.6 | `s=` `\|` groups of `,` lists combined per -11; unknown algorithm and malformed key are PERMERROR items; at most 8 items (local) | ✅ | ✅ | ✅ | ✅ |
| §14 | Full chain walk with Recipe undo | ✅ | ✅ | ✅ | ✅ |
| §13.1, §14.1, §14.2 | A message that verifies with a signed null body Recipe is `localpass` (`Message-Instance m=<x> has a null recipe`) when the verifier's `--accept-localpass` list names the domain that set it, and `PERMERROR: Message-Instance m=<x> has a null recipe` when it does not; signers sign over their own null, and over a signed upstream one only for the listed domains | ✅ | ✅ | ✅ | ✅ |
| §11.2, §14.8 | A body change at m≥2 needs a From change in the same instance (`From header field is unchanged`: verifier PERMERROR, signer refusal); a From already Authentic for the hop's `d=` is accepted (our decision, not in the draft's text) | ✅ | ✅ | ✅ | ✅ |
| §3.4 | `nistp384-sha384` signatures, `k=nistp384` key records | ✅ | ✅ | ✅ | ✅ |
| §16 | DSNs: none for a null top `mf=` or a message not Provisionally Verified; a DSN's `d=` matches the reported `rt=` | ✅ | ✅ | ✅ | ✅ |
| §3.5 | ML-DSA-44 (`mldsa44`) | — | — | — | — |

ML-DSA-44 is deferred: most of our languages lack a library that verifies pure
ML-DSA-44 with a context string. An `s=` item using it is an unknown
algorithm (PERMERROR), which a `|` alternative can override.

**-11 status (2026-12-18, `spec-11` branch):** all five verifiers implement
-11; shared vectors now 149 (745 cells, all agree); signer gate 200/200;
hash matrix 60/60; the nine `vectors/spec-11.json` cases give the same
result and detail in every implementation's own tests. Deploying to
dkim2.com and the prod acceptance tests are still to do.

**-08 acceptance on dkim2.com (2026-10-28):** shared negative vectors 580/580
across all five verifiers; hash matrix, signer gate, Turscar (10 known -08
divergences), fold interop and the charset corpus matrix all pass. On prod:
list smoke 6/6 (Mailman, Sympa, stock route; unsigned and signed upstream),
every captured copy verifies in all five verifiers against live DNS, a real
signed message carrying Auto-Submitted and VBR-Info verifies everywhere and
FAILs everywhere once either header is altered, the reflector's signed path
adds i=2, and the validator API passes the good copy and FAILs the bad one.

---

## Test vector set

### Python-generated (16 emails, `python/tests/expected/`)

All four implementations verify all 16 emails.

| File | What it tests |
|------|---------------|
| `simple-ed25519.eml` | Single-hop Ed25519 signing |
| `simple-rsa1024.eml` | Single-hop RSA-1024 |
| `simple-rsa2048.eml` | Single-hop RSA-2048 |
| `simple-sel2.eml`, `simple-sel3.eml` | Multiple Selectors |
| `emptybody-ed25519.eml` | Empty message body |
| `multiheader-ed25519.eml` | Multiple same-name headers |
| `multirecipient-ed25519.eml` | Multiple RCPT TO |
| `dsn-ed25519.eml` | DSN (null sender `<>`) |
| `dupheaders-ed25519.eml` | Duplicate header fields |
| `multihop-3hop-dup-headers.eml` | Three-hop chain, duplicate headers |
| `multihop-body-footer.eml` | Two-hop: relay adds body footer |
| `multihop-dup-headers.eml` | Two-hop: duplicate headers |
| `multihop-header-add.eml` | Two-hop: relay adds a header |
| `multihop-header-replace.eml` | Two-hop: relay replaces a header |

### Perl-generated (10 emails, `perl/tests/expected/`)

All four implementations verify all 10 emails.

### Cross-implementation verification

The Perl `t/interop.t` test verifies all Python expected emails.  The Python
`tests/run_tests.sh` verifies Python-generated emails with the Python verifier.
The Go test suite includes verification of the shared test vectors.

The cross-implementation runners in `util/` (see the README); counts as on
the -08 tree (2026-10-18) unless marked -11:

| Runner | Cells | What it checks |
|--------|-------|----------------|
| `util/negative-vectors.sh` | 745 (-11) | 149 vectors: negatives rejected with the exact -11 string (the four signed null body Recipes among them: the runner gives no `--accept-localpass`), positive controls accepted, by all five verifiers |
| `util/signer-gate.sh` | 200 (-11) | 25 chain shapes through the four signers, plain and with the deprecated (no-op) `--allow-null-body-recipe` |
| `util/hash-matrix.sh` | 60 | 4 signers × sha256/sha512/both × 5 verifiers |
| `util/interop-fold-mi.sh` | 57 | FWS in tag values, recipe-less instances |
| `util/turscar-all.sh` | 42 × 5 | Steve Atkins' dkim2tests (a382236) |

---

## Running the test suite

### Python

```bash
cd python
python3 -m venv venv && source venv/bin/activate
pip install cryptography
bash tests/run_tests.sh
```

Add `--generate` to regenerate expected emails.

### Perl

```bash
cd perl
cpanm --installdeps .   # installs CryptX and other deps
perl -I lib t/full-chain.t
perl -I lib t/interop.t
perl -I lib t/verifier-mi-coverage.t
```

### Go

```bash
cd go
go test ./dkim2/...
```

### C

```bash
cd c
make             # requires OpenSSL and cjson via pkg-config
make test        # runs test_base64, test_tagparse, test_hash, test_header,
                 #           test_recipe, test_crypto, test_dns, test_verify
```

The C milter binary (`dkim2-milter`) requires libmilter from a local sendmail
source tree; the sign/verify CLIs and unit tests build without it.

---

## Interoperability issues encountered

These issues were discovered during cross-implementation testing.  All are now
fixed in the reference implementations.  They are recorded here as input for
future spec revisions.

### Critical for interop

**Trailing semicolon in tag-value headers (Issue #1 / Spec issue S1)**  
The spec ABNF permits a trailing `;` after the last tag.  Python always emits it;
some implementations omitted it.  Because canonicalization retains `;`, the
signing input differed:

```
# With trailing `;` (Python):
message-instance:m=1;h=sha256:abc:def;\r\n

# Without (some implementations):
message-instance:m=1;h=sha256:abc:def\r\n
```

Fix: verifiers must use the raw header bytes, not a reconstructed form.  The spec
should normatively require the trailing `;`.

**Verifier using reconstructed form instead of raw bytes (Issue #2)**  
The C verifier initially called format functions on parsed structs to reconstruct
the signing input.  This lost any formatting details from the original header.  The
correct approach: take the raw header value as received, blank the `s=` sig bytes
in-place, and canonicalize.

**Ed25519 prehash convention (Spec issue S2)**  
The spec does not explicitly state whether Ed25519 signing uses the raw message or a
SHA-256 pre-hash.  All reference implementations use SHA-256 pre-hash (i.e., sign
`SHA256(signing_input)` rather than signing `signing_input` directly).  The spec
should add a normative statement.

**Same-name header ordering (Spec issue S5)**  
The spec describes sorting headers by name but does not specify the relative order
of same-name headers.  All implementations use the message's original bottom-up
order within each name group (i.e., oldest instance first).

### High severity

**Which MI headers are in scope for a signature (Spec issue S7)**  
The spec is ambiguous about whether the signing input for signature `i=K` should
include all MI headers in the message or only those with `m= ≤ sig.m`.  All
implementations now use `m ≤ sig.m`, but this should be made explicit in the spec.

**Folded base64 in MI headers (Issue #14)**  
The C implementation initially compared base64 hash values as strings.  Long hash
values may be folded with CRLF whitespace, making string comparison unreliable.
Fix: decode base64 before comparing.

**MAIL FROM angle bracket handling (Issue #8)**  
The `mf=` value is base64 of the MAIL FROM *with* angle brackets (e.g.,
`<user@example.com>`).  Some implementations decoded it without brackets or with
inconsistent bracket handling, causing domain matching to fail.

### Medium severity

**Ascending m=/i= order conflicts with storage order (Spec issue S6)**  
Headers are prepended to the message (newest first), but the signing input requires
ascending order.  Implementations must reverse the order when building the signing
input.  The spec should make this explicit.

**Leading whitespace in header values (Spec issue S4)**  
Header values after the colon often have leading whitespace.  §5.2 canonicalization
strips this, but the interaction with §8.5 (which strips all whitespace including
folded continuations) was easy to conflate.

---

## Open spec issues

These have not been resolved and should be addressed in a future draft revision:

| ID | Issue | Impact |
|----|-------|--------|
| S1 | Trailing `;` in tag-value should be normative | Critical for interop |
| S2 | Ed25519 prehash convention must be stated | Critical for interop |
| S5 | Same-name header ordering within name group | Medium |
| S6 | Signing input order (ascending) vs wire order (descending) | Medium |
| S7 | Which MI headers are in scope for each signature | Critical for interop |
| S8 | No worked test-vector example in spec | High — helps all implementors |

---

## Shared test infrastructure

```
dns.json       DNS TXT records for all test domains (test1..test5.dkim2.com,
               and mail.test2.dkim2.com for the -08 Chain of Custody vectors)
keys/          Private key files for all selectors, all test domains
               Format: <selector>._domainkey.<domain>.pem  (PKCS#8 PEM)
spec/          draft-ietf-dkim-dkim2-spec-07.txt (and the earlier drafts)
```

Test domains: `test1.dkim2.com` through `test5.dkim2.com`  
Test Selectors per domain: `ed25519`, `rsa1024`, `sel1`, `sel2`, `sel3`

Key format: PKCS#8 PEM (Go, Python, C) and Crypt::PK objects (Perl).  The
`DKIM2TestKeys` Perl module loads keys from the shared `keys/` directory.

---

## Contributing a new implementation

1. Clone the repo.
2. Add your implementation under a new top-level directory.
3. Point your verifier at `dns.json` for public key lookup.
4. Run verification against `python/tests/expected/*.eml` and
   `perl/tests/expected/*.eml`.
5. Generate signed emails from the source messages in `python/tests/emails/` and
   verify them with at least one other implementation.
6. Add your expected emails directory to `perl/t/interop.t` and
   `python/tests/run_tests.sh` so the cross-check runs automatically.

The most common first-failure mode is the signing input construction — use the
Python implementation's `--verbose` output to trace what headers are being hashed.
