# DKIM2 spec -11 audit checklist

Spec text: spec/draft-ietf-dkim-dkim2-spec-11.txt (published 2026-12-17).
Previous audited: spec/draft-ietf-dkim-dkim2-spec-09.txt. -10 is in spec/ too;
it introduced everything below, with FULLPASS/PASS where -11 has
PASS/LOCALPASS. This audit is 09 -> 11.
Companion: draft-ietf-dkim-dkim2-dns-04 (DKIMKEYS, 2026-12-16). -11 still
cites draft-gondwana-dkim2-authres-02, which has no LOCALPASS (item F).
Our code targets -09. "Current" below describes Perl Mail::DKIM2 0.37.

## Section numbering 09 -> 11

- New §3.4 (P-384-SHA384). ML-DSA-44 3.4 -> 3.5, Other algorithms 3.5 -> 3.6,
  Selectors 3.6 -> 3.7, Key management 3.7 -> 3.8, Domain Policy Record
  3.8 -> 3.9.
- New §11.2 (New From header field when a message body is changed), appended.
- §13.1 is retitled "Limitations on handling a Correctly Transported DKIM2
  Message"; its number is unchanged.
- Every other number is unchanged.
- DKIMKEYS -04: new §6.1, new §7.3; IANA 7.3-7.6 -> 7.4-7.7.

## Wire format

One addition: the sig-name `nistp384-sha384` and the key type `nistp384`. Hash
inputs, signing input, Recipes and every existing tag are the same as -09.

## Changes

A. P-384-SHA384 (§3.4, §10.9 ABNF, §14.5; DKIMKEYS -04 §4.2, §4.3). Verifiers
   MUST implement it; "Verifiers MUST implement all six algorithms" (two hash,
   four signing).
   - Signing: SHA-384 over the §12.8 signing input, then ECDSA on P-384. The
     signature is r || s, each a 48-octet unsigned big-endian integer (96
     octets, not DER).
   - Key record: k=nistp384, p= the 97-octet uncompressed point (0x04, x, y)
     with no SubjectPublicKeyInfo wrapper. Any other length, a first octet
     other than 0x04, or a point not on the curve is malformed ("public key
     <s1> is malformed").
   - Current: Perl implements rsa-sha256 and ed25519-sha256 (Key.pm
     %SIGNATURE_ALGORITHM); nistp384-sha384 is "algorithm unknown" and
     k=nistp384 "has an unsupported key type". CryptX (already our one crypto
     dependency) has it: Crypt::PK::ECC sign_hash_rfc7518/verify_hash_rfc7518
     give the raw r||s form, export_key_raw('public') the 97-octet point.
   - Other impls: Python (cryptography), Go (crypto/ecdsa), C (OpenSSL) and JS
     (WebCrypto ECDSA P-384, whose signature format is already r||s) all have
     a library.
   - Needs a shared test key and dns.json record, signer support (Signer,
     dkim2sign, milter key auto-detection, builddns.pl) and vectors.
   - Standing gap, unchanged: Perl and JS do not verify mldsa44 (no library).

B. Two classes of good message and a sixth state (§2.11, §13, §13.1, §14.1,
   §14.2).
   - Correctly Transported: signatures, header hashes, Chain of Custody and
     Authentic From all check out.
   - Fully Verified: Correctly Transported and no Null Recipe anywhere.
   - PASS = Fully Verified. LOCALPASS = Correctly Transported but not Fully
     Verified (a Null Recipe is present). FAIL = not Correctly Transported.
   - A Null Recipe is accepted or not by local policy. "If the message is not
     accepted then this SHOULD be reported as a PERMERROR mentioning the
     presence of the relevant Null Recipe" (§14.2). PERMERROR now also covers
     "unacceptable for a (DKIM2 related) local policy reason such as an
     unacceptable algorithm or a Null Recipe" (§14.1).
   - Human-readable strings are for results other than PASS or LOCALPASS.
   - Current: a covered Null Recipe is always PERMERROR "Message-Instance
     m=<x> has a null recipe" (Verifier.pm:321), made BEFORE the chain walk and
     the signatures. Under -11 that is the "policy says no" outcome. The
     "policy says yes" outcome (LOCALPASS) needs everything else verified
     first, so the null check moves from a pre-check to a property of the
     finished verification, at least when the policy accepts.
   - fully_verified() (deprecated in 0.29) is true exactly for PASS, which is
     the -11 definition again.
   - Signers (§12): "MUST NOT sign the message unless it is a Fully Verified
     DKIM2 Message ... or there is an out-of-band arrangement (see §12.3 and
     also §13.1)". Gate already refuses an upstream Null Recipe and signs over
     our own. A gate that accepts LOCALPASS upstream would be the out-of-band
     arrangement.
   - Consumers: every `result eq 'pass'` test (DSN.pm, Gate.pm, Reflector.pm,
     Validate.pm, the two authmilter handlers, dkim2-milter, hm, Topicbox)
     treats a new `localpass` as not-pass, which is the safe direction.

C. A body change needs a From change (§11.2, §12.1, §13, §14.8). NEW.
   - Signer: a hop that changes the body of an incoming DKIM2 message MUST
     also change the From header field, unless it records the body change as
     a Null Recipe. The new From MUST be Authentic. The Body Recipe and the
     From Header Recipe MUST be in the same Message-Instance. Exempt: the m=1
     instance (a message entering DKIM2).
   - Verifier: for every Message-Instance with m > 1 whose r= has a Body
     Recipe other than null, the same r= must have a Header Recipe for From.
     Otherwise NEW string "PERMERROR: Message-Instance m=<x> From header field
     is unchanged" (listed under §14.8).
   - The new From is already held to "Authentic" by the existing §11 rule (the
     lowest i= whose m= is >= the instance's m=).
   - Current: no such check anywhere. Signer side, every body-changing hop we
     run is affected: Mailman and Sympa (footers, always-wrap), the reflector's
     modifying modes, the wrap milter, Topicbox, and every multi-hop fixture
     and vector with a body Recipe at m >= 2 and no From change.
   - Not stated by the draft: whether "changed" needs the old and new values
     to differ, or just a `from` entry in the Header Recipe. A generator never
     emits an entry for an unchanged field, so the entry alone is the cheap
     and interoperable reading.
   - Not stated: where the check goes in the §14.2 order. It reads the Recipe
     only, so it fits with the per-instance content checks, before hashing.

D. d= and mf= (§10.8): "if present" and "when mf= is absent (but nd= is
   present) then no match is required". §14.4 said this in -09 and the
   verifiers already skip the match for nd=. No change.

E. Editorial, no code: MUAs are no longer listed as Verifiers; "header field"
   used consistently; "Null Recipe"/"Header Recipe"/"Body Recipe" capitalised;
   [FIPS-180-4] renamed [NIST.FIPS.180-4]; A-label mapping wording in §18;
   §16.4 says a receiver of a DSN may deal with it itself or, if it
   authenticates, pass it back (the four tests are unchanged).

## Companion drafts

F. authres and debug-header. §14.1 has "one of six states as defined in
   [AUTHRESULTS]" and still cites authres-02, which has five.
   draft-gondwana-dkim2-authres-03 and draft-gondwana-dkim2-debug-header-04
   (../spec 337da23, 2026-12-18) add `localpass`: `dkim2=localpass` in A-R,
   `verify=localpass (Message-Instance m=2 has a null recipe)` in
   X-DKIM2-Info. header.d is given for pass and localpass only; the reason
   property is omitted for pass, localpass and none.

G. DKIMKEYS -04.
   - k=nistp384 (item A). ABNF key-k-tag-type gains it.
   - "TXT records that begin with a v= tag with a value other than DKIM1 MUST
     be ignored" (was "are ignored"/"MUST be discarded"). Already done (0.29).
   - "DO NOT set the string to DKIM2". Already a syntax error for us.
   - h= gains sha384; h= is deprecated and ignored by DKIM2. No change.
   - §6.1 defines nistp384-sha384 for DKIM1 DKIM-Signature a=. Not ours:
     Mail::DKIM2 has no DKIM1 code.
   - The RSA DER reference is corrected to X.690. No change.

## Version bumps

DKIM2_DRAFT -> ietf-dkim-dkim2-spec-11 (perl Common.pm, Mailman
message_instance.py, Sympa DKIM2.pm), each with its own DKIM2_DATE. The version
tests ban spec-09 pointers, with history exceptions. §3.4-§3.8 pointers move
up one (see numbering). Replace c/dkim2-spec.txt wholesale. Update
perl/CLAUDE.md, README, the website (verify page, operator and list-host
guides: LOCALPASS, the From rule, P-384 keys).

## Decisions needed (Bron)

1. Null Recipe policy (B). Proposed: a Verifier option (AcceptNullRecipe),
   off unless set. Off: PERMERROR "Message-Instance m=<x> has a null recipe",
   as 0.29-0.37. On: the message is verified in full and a Null Recipe makes
   the result `localpass`. Gate keeps refusing an upstream null unless told
   otherwise.
2. From rule, verifier (C): enforce with the new PERMERROR in every verifier;
   "changed" = the instance's Header Recipe has a `from` entry.
3. From rule, signers (C): what each body-changing hop does. Options per
   product: rewrite From (the list address / a munged form) whenever the body
   changes; or record a Null Recipe (From may stay, downstream sees LOCALPASS
   or PERMERROR); or refuse to sign. Library level: Signer/Gate refuses to
   sign a non-null Body Recipe at m > 1 without a From Recipe.
4. authres-03 / debug-header-04 (F): add `localpass`.

## Decisions (Bron, 2026-12-18)
1. Null Recipe (B), as revised the same day to match section 14.2: the
   Verifier takes the list of domains whose Null Recipes this receiver
   accepts. Every null from a listed domain: `localpass`. Any other:
   `PERMERROR: Message-Instance m=<x> has a null recipe` (lowest unlisted
   m=), decided after every other check. A localpass is signed over, and
   the DKIM2Verify handler snapshots it. dkim2verify exits 0 for one. DSN
   handling and the validators accept a null from any domain. The first
   form of this decision follows; where the two differ, this paragraph
   holds. First form: the Verifier always reports `localpass`; there is no
   Verifier option. Whether a hop signs on top of a localpass is that
   environment's configuration, as a set of domains allowed to set Null
   Recipes: Gate `AcceptLocalPass => [domains]`, `--accept-localpass D` in
   dkim2-milter and dkim2sign, `accept_localpass: [domains]` in the
   DKIM2Sign handler. The domain that set a Null Recipe is the d= of the
   lowest i= signature whose m= reaches the instance; the match is exact.
   An upstream localpass with a null from any other domain is refused as
   upstream-chain. dkim2verify exits 1 for localpass unless every null is
   from a domain given with --accept-localpass.
4. Published by Bron (item F).
2. From rule (C), verifiers: enforced. An instance above m=1 with a Body
   Recipe other than the Null Recipe must have a header Recipe for From,
   else `PERMERROR: Message-Instance m=<x> From header field is unchanged`.
   Exception (Bron): an instance that keeps a From already Authentic for
   the d= of the hop that added it (the lowest i= whose m= reaches the
   instance) passes. The check runs after every Authentic From check.
   A header-only Recipe does not need a From change (the spec text; Bron's
   words were "any M-I with a recipe" -- confirm).
3. From rule, signers: the Signer refuses to sign such an instance. One
   hop adds one instance: `Hop->next_instance(Outbound => 1)` replaces the
   unsigned instances above the signatures with one, so the wrap milter's
   body change and Mailman's From rewrite are in the same instance.
   Audit of the list managers (2026-12-18):
   - Follow the rule: Mailman and Sympa with `dkim2_message_instance` on
     (From always rewritten, one egress instance, or a Null Recipe), every
     Reflector mode.
   - Stock-Mailman route: needs `munge_from` unconditionally (already the
     documented setting). Without it a DKIM2-signed post is now a 550.
   - Topicbox: open. A group with `from=sender` adds a footer to a
     DKIM2-signed post and keeps the author's From; so does the ARC
     exemption for fastmail recipients. The 0.38 Signer refuses those.
