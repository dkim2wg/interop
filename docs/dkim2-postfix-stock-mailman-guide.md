# DKIM2 for stock Mailman on Postfix

- **Spec:** draft-ietf-dkim-dkim2-spec-11 (Mail::DKIM2 0.38 is the first
  release for -11; the status line below describes an earlier deployment)
- **Audience:** a Postfix operator who runs Mailman 3 as released (3.3.8 or
  3.3.10, no patches, no plugins) and wants DKIM2 on some lists only
- **Status (2026-10-14):** the dkim2.com host runs this route for two
  lists whose Mailman behaves as stock (Ubuntu 25.10, Postfix 3.10, Mailman
  3.3.10, Mail::DKIM2 0.20): plain and DKIM2-signed posts verify
  downstream, and 316 of 317 real archive messages in assorted charsets and
  encodings came out verifying with five independent verifiers (the other
  one Mailman itself bounces, patched or not).

This guide turns DKIM2 on for chosen lists of a stock Mailman. Mailman is
not changed: two DKIM2 milters do all the DKIM2 work, and Postfix routes
only the chosen lists' mail through them. Every other list, domain and
message on the host goes through Postfix as it does today, with whatever
milters (DKIM signing, ARC, spam filtering) you already run.

If you can install a patched Mailman, the [Postfix mailing-list host
guide](dkim2-postfix-list-host-guide.md) is the other route: there Mailman
records its own changes. Read the [operator guide](dkim2-operator-guide.md)
for what DKIM2 is and why; this document assumes it.

---

## 1. What you get

```
  Internet ──▶ Postfix :25 (no DKIM2 milter)
                 ├─ post to a DKIM2 list ──▶ 127.0.0.1:10571 ──▶ wrap milter ──▶ Mailman LMTP
                 └─ everything else ───────▶ as today

  Mailman ──▶ 127.0.0.1:10572 (your existing milters)
                 ├─ a DKIM2 list's copy ──▶ FILTER ──▶ 127.0.0.1:10587 ──▶ signing milter ──▶ out
                 └─ everything else ───────────────────────────────────────────────────────▶ out
```

A post to a DKIM2 list arrives, and the **wrap milter**:

1. verifies any DKIM2 chain it carries and adds `Authentication-Results`;
2. stamps `Message-Instance` `m=1` if the post has none (a sender that
   does not sign DKIM2);
3. if the post's chain verified (or it had none), keeps a snapshot of it;
4. if the post is a single part, wraps it (section 2) and records the wrap
   as the next `Message-Instance`, keeping a snapshot of the wrapped post
   instead;
5. names that snapshot in an `X-DKIM2-Snapshot` header: a random token,
   meaningful only to this host. Any `X-DKIM2-Snapshot` a post arrives with
   is removed first;
6. says how the chain verified in an `X-DKIM2-Arrival` header (`pass`,
   `localpass`, `none`, `fail`, `permerror` or `temperror`), which is likewise removed
   from anything that arrives with one.

Mailman then does what it always does: subject prefix, `List-*` headers,
footer. Each copy goes back to Postfix, and the **signing milter**
finds the snapshot by that token, removes both headers, compares the copy
with the snapshot, records the wrap and Mailman's changes as one
`Message-Instance` in place of the wrap milter's, and adds a `DKIM2-Signature` for your list
domain. The snapshot is its proof that the post's chain verified on
arrival, so it does not verify the sender's signatures again; a copy whose
`X-DKIM2-Arrival` is not `pass`, `localpass` or `none` is not signed at all. (The wrap milter gives `localpass` only for a null body Recipe from a domain in its `--accept-localpass`.) A receiver that verifies DKIM2 can undo each step back to what the
sender signed. A post from a sender that does not sign DKIM2 has no
signature for those instances to build on, so its copy leaves with a single
`Message-Instance`, `m=1`, whose Recipes go straight back to the post as it
arrived, wrap and From rewrite included (-11 §12.1 lets the first instance
record the changes made as a message enters DKIM2).

A receiving verifier that gets `dkim2=pass` knows which hops handled the
message, that each change was declared by the hop that made it, and that
the envelope at each hop matched the one before. It does not know that the
message is wanted or that a declared change was benign.

## 2. Why the wrap

Mailman adds a list header or footer one of three ways:

- to a **single-part `text/plain`** post, by pasting it into the text. It
  decodes the body, adds the footer and encodes it again, often as base64.
  Every line of the body changes, and the only honest record of that is a
  "null" body Recipe: the original body cannot be recovered, and under -11
  a verifier reports that as a PERMERROR unless the receiver has listed
  your list domain (then `localpass`).
- to a **`multipart/mixed`** post, as an extra part. The original parts are
  untouched.
- to anything else (a text and HTML post, say), by wrapping it in a
  `multipart/mixed` itself.

So the wrap milter turns every single-part post into a `multipart/mixed`
with one part before Mailman sees it. The part carries the post's own
`Content-Type`, `Content-Transfer-Encoding` and other `Content-*` fields
and its body, byte for byte. Mailman then takes the second route and adds
its footer as a part of its own. Subscribers see the footer as a separate
part, as they already do for HTML mail. The Recipe for the list's changes
is a handful of lines plus "copy the body", whatever the post's charset or
encoding.

The wrap milter records the wrap as a `Message-Instance` of its own, marked
`X-DKIM2-Info: ... action=wrap-single-part;`. The signing milter replaces it
with one instance for the wrap and Mailman's changes together: a body
change and the From change that has to come with it must be in the same
`Message-Instance` (-11 §11.2). A post from a DKIM2-signing sender reaches
subscribers with two: `m=1` (the sender) and `m=2` (the list host,
`X-DKIM2-Info: ... action=restarted-unsigned-mi=m=2;`). A post from a
sender that does not sign DKIM2 reaches them with one, `m=1`, for the
arrival stamp, the wrap and the list's changes
(`X-DKIM2-Info: ... action=restarted-unsigned-mi=m=1,m=2;`).

## 3. Keys, DNS and Mail::DKIM2

As in the list-host guide, [step 2 (prerequisites)](dkim2-postfix-list-host-guide.md#2-prerequisites),
[step 3 (keys and DNS)](dkim2-postfix-list-host-guide.md#3-keys-and-dns) and
[step 4 (install Mail::DKIM2)](dkim2-postfix-list-host-guide.md#4-install-maildkim2).
You need Mail::DKIM2 0.38 or later (the first for -11, whose signing milter
sends one instance for the wrap and the list's changes; 0.29 was the first
for -09; 0.23 was the first
for -08, whose signing milter sends a plain post's copy with a single `m=1`;
0.20 was the first with `--wrap-single-part`)
and Sendmail::PMilter 1.28 or later:

```bash
cpanm Mail::DKIM2 Sendmail::PMilter
```

The signing domain is the domain of the list's envelope sender
(`LIST-bounces@lists.example.org`), so the key goes in
`/etc/dkim2/keys/lists.example.org/`.

Check: `dkim2-milter --help` mentions `--wrap-single-part`.

## 4. The milters

Two units from `deploy/examples/`: `dkim2-milter-wrap.service` (inbound for
DKIM2 lists: verify, stamp, wrap) and `dkim2-milter-outbound.service`
(sign). Do not install `dkim2-milter-inbound.service`: in this setup port
25 runs no DKIM2 milter.

```bash
install -d -m 750 -o dkim2 -g postfix /var/spool/postfix/var/run
install -d -m 750 -o dkim2 -g postfix /var/spool/dkim2/snapshots
cp interop/deploy/examples/dkim2-milter-wrap.service \
   interop/deploy/examples/dkim2-milter-outbound.service /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now dkim2-milter-wrap dkim2-milter-outbound
```

Both share `/var/spool/dkim2/snapshots`; that is how the signing milter
finds the wrapped post. The sockets are
`/var/spool/postfix/var/run/dkim2-milter-wrap.sock` and
`dkim2-milter-out.sock`, which Postfix (chrooted) sees as
`unix:var/run/dkim2-milter-wrap.sock` and `unix:var/run/dkim2-milter-out.sock`.

A list that rewrites bodies itself gets a null body Recipe (section 9),
which the signing milter signs. A verifier then reports a PERMERROR, or
`localpass` where the receiver has listed your list domain.
`--allow-null-body-recipe` is deprecated and does nothing; drop it from an
older unit. The signing milter adds nothing at all
to mail from a sender it has no key for, beyond removing instances no
signature covers (section 7).

Check: `journalctl -u dkim2-milter-wrap -n 5` shows `wrapping single-part
posts`; `journalctl -u dkim2-milter-outbound -n 5` shows `signing enabled
via keydir /etc/dkim2/keys`.

## 5. Postfix

### main.cf

From `deploy/examples/postfix-stock-mailman-main.cf.fragment`:

```
transport_maps = hash:/etc/postfix/dkim2-lists, hash:/var/lib/mailman3/data/postfix_lmtp
disable_mime_output_conversion = yes
```

`transport_maps` lists the DKIM2 list map first and then the map you have
now; keep your existing entries and their types (Mailman's map may be
`regexp:` on your host). `disable_mime_output_conversion` stops Postfix
converting an 8bit body to 7bit on its way to a server without 8BITMIME:
that rewrites `Content-Transfer-Encoding` after signing and breaks the
signature.

Leave `smtpd_milters` and `non_smtpd_milters` as they are: no DKIM2 milter
goes on port 25 or on locally submitted mail. Do point your port 25 smtpd
at the header-keeping cleanup, by adding

```
  -o cleanup_service_name=cleanup-dkim2
```

under the `smtp inet ... smtpd` line in `master.cf`, once the fragment
under "master.cf" below has defined `cleanup-dkim2`: Postfix cannot hand
mail to a cleanup service that does not exist. Postfix's default
cleanup removes `Bcc`, `Resent-Bcc` and `Content-Length`, which DKIM2
hashes, so a signed post carrying one of them would fail at the wrap
milter and go out unwrapped and unsigned. (On mail you send yourself, Bcc
is removed on submission as before.)

### The maps

`/etc/postfix/dkim2-lists` (from `deploy/examples/postfix-dkim2-lists`),
one line per DKIM2 list, its posting address:

```
dkim2-test@lists.example.org    smtp:[127.0.0.1]:10571
```

`/etc/postfix/dkim2-list-senders` (from
`deploy/examples/postfix-dkim2-list-senders`), one line per DKIM2 list,
matching the envelope senders Mailman uses for it: the list address, its
`-bounces` address, and the VERP form of that:

```
/^dkim2-test(-bounces(\+.*)?)?@lists\.example\.org$/    FILTER smtp:[127.0.0.1]:10587
```

```bash
postmap /etc/postfix/dkim2-lists
```

(The sender map is a `regexp:` table, built into every Postfix, and needs
no `postmap`.)

### master.cf

Append `deploy/examples/postfix-stock-mailman-master.cf.fragment`. It
defines `cleanup-dkim2` (skip it if you have it from the list-host guide)
and three loopback listeners:

- **10571, the wrap listener.** `transport_maps` sends the DKIM2 lists'
  posts here. Its milter is the wrap milter, and `content_filter` hands
  every message it accepts straight to Mailman's LMTP (`127.0.0.1:8024`,
  Mailman's default; use your `lmtp_host`/`lmtp_port`). Transport is chosen
  per recipient, so if a post is addressed to a DKIM2 list and to someone
  else on this host, only the list's copy comes through here.
- **10572, Mailman's submission listener.** It keeps `main.cf`'s
  `smtpd_milters`, so the DKIM signing, ARC or filtering your lists get
  today still applies to every list, DKIM2 or not. (If your
  `smtpd_milters` includes a DKIM2 milter, from the list-host guide, set
  `-o smtpd_milters=` on this listener to the others.) Its
  `check_sender_access` sends a DKIM2 list's copies to the signer and lets
  everything else go out as it does today.
- **10587, the signer.** The signing milter, for the DKIM2 lists' copies
  only. `content_filter=` is empty here, so a host-wide content filter does
  not send a copy round again after it is signed, and `no_address_mappings`
  leaves the recipient alone: 10572 already applied your canonical and
  virtual maps, and a second pass would let `always_bcc` or
  `recipient_bcc_maps` add a recipient to the transaction, which the
  signature's `rt=` would then name.

The ports are free loopback ports clear of the 10024–10026 that amavis and
similar content filters conventionally use. Any others do, as long as the
transport map, the sender map and `mailman.cfg` agree.

The sender map is on 10572 only, a listener nothing but this host can
reach. On port 25 it would let anyone put a list's bounce address in
`MAIL FROM` and have the host sign their mail. Anything that can connect to
10572 or 10587 on this host can still have mail signed as a DKIM2 list's,
so on a host shared with untrusted local users, firewall those ports to the
Mailman and Postfix users.

The wrap listener and the signer each set their own `myhostname`. Each of
those hops is Postfix's SMTP client talking to Postfix's own smtpd, and
without a distinct name in the greeting the client refuses the delivery as
"mail for [127.0.0.1]:10571 loops back to myself".

The signer and the wrap listener use `cleanup-dkim2`, which keeps
`Bcc`, `Resent-Bcc` and `Content-Length` on mail that is signed (see the
list-host guide, "Keep Bcc, Resent-Bcc and Content-Length"), and turn off
Postfix's header rewriting for local clients
(`local_header_rewrite_clients=`): each hop's client is Postfix itself on
127.0.0.1, which counts as local, and the rewriting (qualifying addresses,
adding `Resent-` fields) would change a signed post before the milter
checks it.

```bash
postfix check && postfix reload
```

Check: `postconf -M | grep -E '127.0.0.1:(10572|10571|10587)'` shows the
three listeners; `ss -ltn | grep -E ':(10572|10571|10587) '` shows them
listening.

## 6. Mailman

In `mailman.cfg`, two stock settings (comments on their own lines: Mailman's
config parser keeps an inline comment as part of the value):

```ini
[mta]
# The routing listener (section 5).
smtp_port: 10572
# One recipient per transaction.
max_recipients: 1
```

`max_recipients: 1` matters twice. A `DKIM2-Signature` records the
transaction's recipients in `rt=`, readable by anyone who gets a copy, so
with many recipients per transaction every subscriber could read the
roster. And the sender map routes whole transactions, which is only exact
when each one carries one list's copy to one subscriber.

```bash
systemctl restart mailman3
```

Nothing else changes in Mailman's code. One per-list setting is needed on
every DKIM2 list since -08: From must be Authentic for the list's signature
(-11 §11), and stock Mailman cannot rewrite From in code, so have its DMARC
mitigation do it on every post:

```bash
curl -u restadmin:PASSWORD -X PATCH -H 'Content-Type: application/json' \
     http://localhost:8001/3.1/lists/LIST.DOMAIN/config \
     -d '{"dmarc_mitigate_action": "munge_from", "dmarc_mitigate_unconditionally": true}'
```

(or, in Postorius, the list's DMARC mitigation settings: "Replace From:
with list address", and "DMARC Mitigate unconditionally"). Copies then carry
`From: "Author via List" <list@lists.example.org>` with the author in
`Reply-To`. It matters for posts from senders that do not sign DKIM2,
where the list's signature is the first (`i=1`): without it the signing
milter refuses to originate a copy whose From is not in the list domain
(`From header field is not Authentic for d=...`) and the copy goes out
unsigned. With it, the copy's single `m=1` carries the munged From and its
Recipe the author's original From, so `i=1` verifies.
A DKIM2-signed post needs it as well: a hop that changes the body has to
change From in the same `Message-Instance` (-11 §11.2), and without it the
milter refuses the copy with
`550 5.7.1 not signing: Message-Instance m=2 From header field is unchanged`.
The munged From is Authentic for the list's own signature.

The munged From is the list's posting address, so it is Authentic only if
that address's domain is equal to, or a subdomain of, the domain the
signing milter signs the list's mail with (the domain of the key it finds
for the list's envelope sender): `list@lists.example.org` with
`d=lists.example.org` or `d=example.org` works, and since -09 so does
`list@example.org` with `d=lists.example.org` when the milter lists
example.org with `--parent-from` (or a keydir `parent-from` file), unless example.org publishes
`v=DKIM1; f=strict` at `_domainkey.example.org` (operator guide, "Domain
Policy Record"). Otherwise the milter refuses every munged
copy; one whose post arrived DKIM2-signed is answered `550 5.7.1`, which
Mailman counts as a bounce against the subscriber. That `550` answers every
other refusal of a signed post too (a broken upstream chain, say). The milter logs both domains:
`From domain <posting domain> is not d=<signing domain> or below it`.
Check each DKIM2 list's posting address against its signing domain when you
add it to the maps.

Otherwise a list is a DKIM2 list because it is in the two maps.

## 7. Adding and removing a list

To add `announce@lists.example.org`: one line in each map,

```
announce@lists.example.org    smtp:[127.0.0.1]:10571
/^announce(-bounces(\+.*)?)?@lists\.example\.org$/    FILTER smtp:[127.0.0.1]:10587
```

then `postmap /etc/postfix/dkim2-lists && postfix reload`. To remove it,
delete both lines and do the same. Add the key first: a list whose domain
has no key in `/etc/dkim2/keys` is wrapped but not signed, and the signing
milter removes the wrap milter's unsigned instances from its copies
(`X-DKIM2-Info: ... action=removed-unsigned-mi=...;`), so they leave
without DKIM2 rather than with promises no signature keeps.

Keep every DKIM2 list in both maps. The signing milter can only record
Mailman's changes against a snapshot the wrap milter kept, so a list in
`dkim2-list-senders` alone gets its copies signed only when the post came
from a sender that does not sign DKIM2 (as a new message, `m=1`); a
DKIM2-signed post's copies would go out unsigned.

## 8. Check it works

Post to the list, from a DKIM2-signing address if you have one, and read
the copy a subscriber receives:

```bash
grep -iE '^(X-DKIM2-Info|Message-Instance|DKIM2-Signature|Authentication-Results):' copy.eml
```

From a plain sender: one `Message-Instance`, `m=1`, beside an
`X-DKIM2-Info` with `action=restarted-unsigned-mi=m=1,m=2` (the arrival
stamp and the wrap it replaced), and one `DKIM2-Signature` with `i=1`,
`m=1` and your domain in `d=`; undoing `m=1` gives the post as it arrived,
author's From and all. From a DKIM2-signing sender: the sender's `m=1` and
`i=1`, then one `m=2` for the wrap and the list's changes (beside an
`X-DKIM2-Info` with `action=restarted-unsigned-mi=m=2`, the wrap instance
it replaced) and your `i=2`.

```bash
dkim2verify copy.eml
# pass (i=1..1 verified)        plain sender
# pass (i=1..2 verified)        DKIM2-signing sender
```

The footer is its own MIME part. Paste the copy into
<https://dkim2.com/validate/> for each hop undone in turn, or mail the list
from, or forward a copy to, `reflector-both@dkim2.com` for a third-party
verdict (the other reflector addresses are listed at <https://dkim2.com/>).

Then post to a list that is not in the maps: its copies carry no
`Message-Instance`, `DKIM2-Signature` or DKIM2 `X-DKIM2-Info` at all.

## 9. Limits and troubleshooting

- **Postfix's own bounces** for the list domain are not signed in this
  setup (no `non_smtpd_milters`). The list-host guide's
  `internal_mail_filter_classes = bounce` setup signs them, at the cost of
  running the signing milter on all locally generated mail.
- **Content filtering.** A list with content filtering on
  (`filter_content`) loses the wrap. Mailman's filter turns a
  `multipart/mixed` with one part back into that part
  (`mime_delete.recast_multipart`), before the footer is added, so the
  footer is pasted inline after all. Stripping attachments or converting
  HTML rewrites the body anyway. Either way the list's instance has a null
  body Recipe. The outbound milter signs it, and under -11 a verifier
  gives it `permerror (PERMERROR: Message-Instance m=2 has a null recipe)`
  unless the receiver has listed your list domain. Turn
  content filtering off on a DKIM2 list.
- **Posts from senders that do not sign DKIM2 (-08 on).** The list's
  signature is the first (`i=1`), so (-11 §11, -07 contract C5) the From of the
  copy's `m=1` must be Authentic for the list domain. The copy carries a
  single `m=1` with the munged From (section 6), and the author's From is
  only in its Recipe, which C5 never checks. Without `munge_from` the
  signing milter refuses and the copy goes out unsigned. (The earlier
  shape, an `m=1` with the author's From under the list's `m=2` and `i=1`
  over `m=2`, is also valid under the corrected C5, which checks the From
  as it was when each signature was made; the single `m=1` is simply
  shorter.)
- **The `exploded` flag** (-11 §12.5: a hop that sends copies of a message
  to more than one address sets `f=exploded` on its signature). Stock
  Mailman does not ask for it, as the patched Mailman and Sympa do with
  `X-DKIM2-Exploded: yes`, so the signing milter goes by `List-Id`: every
  copy that has one is signed with the flag, except by a first signature
  (a post from a sender that does not sign DKIM2), which never carries it.
  Needs Mail::DKIM2 0.32.
- **A post whose DKIM2 chain is already broken** when it arrives (damaged in
  transit, or someone's edit of a signed post) gets no snapshot and is not
  wrapped (`not wrapping ...: arrival result fail` in the wrap milter's
  log). It is still delivered; its footer is pasted inline, and its copies
  go out unsigned: the host never signs a change it cannot account for.

| Symptom | Cause | Fix |
|---|---|---|
| `loops back to myself` in the mail log | A loopback listener greets with your own `myhostname` | Keep the `-o myhostname=` lines on 10571 and 10587 |
| A DKIM2 list's copies go out unsigned; `no signing key for` in `journalctl -u dkim2-milter-outbound` | No key directory for the envelope sender's domain | Add `/etc/dkim2/keys/<domain>/<selector>.key` and restart the milter |
| A DKIM2 list's copies have no `Message-Instance` at all | The copy did not go through 10587 | Check `smtp_port: 10572` and the sender map's pattern for that list |
| Posts reach Mailman without the wrap | The post did not go through 10571 | Check `dkim2-lists`, `postmap`, and that it comes first in `transport_maps` |
| Copies fail with a body-hash mismatch at some hosts | 8bit converted to 7bit after signing | `disable_mime_output_conversion = yes` |
| Every subscriber's address in `rt=` | Many recipients per transaction | `max_recipients: 1` |
| `550 5.7.1 From header field is not Authentic for d=...` bounces, or `matching From is not authentic` downstream | The list does not rewrite From | `dmarc_mitigate_action: munge_from` and `dmarc_mitigate_unconditionally: true` (section 6) |
| `550 5.7.1 not signing: Message-Instance m=2 From header field is unchanged` bounces on DKIM2-signed posts | The list adds its footer and keeps the author's From | As above |
