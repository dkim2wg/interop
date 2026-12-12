"""Two local limits (2026-12-11), local policy rather than the draft's:

MAX_FIELD_LENGTH (65536): no header field longer than this many octets,
counted from the first octet of its name through the last octet of its last
line (folds included, the line break ending the field not).  The verifier
says "PERMERROR: header field too long" for a message with a DKIM2 field,
right after the malformed-header check and before everything else; the
signer refuses such a message, and refuses to emit a DKIM2-Signature or a
Message-Instance over the limit (a body Recipe falls back to the null body
Recipe first).

MAX_RECIPIENTS (100): no rt= with more addresses.  The verifier gives
"PERMERROR: DKIM2-Signature i=N has more than 100 recipients" after the rt=
syntax check and before the s= checks and any key fetch; the signer refuses
to sign for more.
"""
import json
import os
import sys
import time

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, os.path.dirname(HERE))
import dkim2sign  # noqa: E402
import dkim2verify  # noqa: E402
from dkim2sign import (  # noqa: E402
    SigningRefused, b64, b64json, build_message_instance, build_recipes,
    parse_message, sign_message,
)

sys.path.insert(0, HERE)
from util_fixtures import bnv  # noqa: E402

with open(os.path.join(ROOT, "dns.json")) as _fh:
    DNS = json.load(_fh)
KEY = os.path.join(ROOT, "keys", "sel1._domainkey.test1.dkim2.com.pem")
LONG = "PERMERROR: header field too long"
MALFORMED = "PERMERROR: malformed header field"
TOO_MANY = "PERMERROR: DKIM2-Signature i=1 has more than 100 recipients"

PLAIN = (b"From: brong@test1.dkim2.com\r\nTo: x@example.com\r\n"
         b"Subject: hi\r\n\r\nbody\r\n")

MODES = [
    {},
    {"full_chain": True},
    {"full_chain": True, "walk": "undo"},
    {"headers_only": True},
]


def verify(msg, **kw):
    return dkim2verify.verify_message(msg, DNS, skip_timestamp_check=True, **kw)


def unfolded(n):
    """An unfolded Keywords field of exactly n octets."""
    f = b"Keywords: "
    return f + b"x" * (n - len(f))


def sign(raw, **kw):
    return sign_message(raw, "sel1", "test1.dkim2.com", KEY,
                        mailfrom="brong@test1.dkim2.com",
                        rcptto=kw.pop("rcptto", ["x@example.com"]),
                        timestamp=int(time.time()), **kw)


def test_constants():
    assert dkim2sign.MAX_FIELD_LENGTH == 65536
    assert dkim2sign.MAX_RECIPIENTS == 100


def test_field_too_long_helper():
    assert not dkim2sign.field_too_long([unfolded(65536)])
    assert dkim2sign.field_too_long([unfolded(65537)])
    folded = b"Keywords: a" + b"\r\n b" * 30000
    assert dkim2sign.field_too_long([folded]) is (len(folded) > 65536)


# -- verifier, long field -------------------------------------------------

@pytest.mark.parametrize("kw", MODES)
def test_folded_field_at_limit_passes(kw):
    r = verify(bnv.build_positive_field_at_limit(), **kw)
    assert r.ok, r


@pytest.mark.parametrize("kw", MODES)
def test_folded_field_over_limit_permerror(kw):
    r = verify(bnv.build_header_field_too_long(), **kw)
    assert r.status == "permerror"
    assert r.message == LONG
    assert r.errors[0] == LONG


def test_unfolded_field_at_and_over_limit():
    signed = sign(PLAIN.replace(b"Subject: hi\r\n",
                                b"Subject: hi\r\n" + unfolded(65536) + b"\r\n"))
    assert verify(signed, full_chain=True).ok
    # One octet more (the hash breaks too, but the length comes first).
    longer = signed.replace(b"x" * 100 + b"\r\n", b"x" * 101 + b"\r\n", 1)
    r = verify(longer, full_chain=True)
    assert r.message == LONG, r


def test_every_field_counts_even_unhashed():
    # X-* is excluded from the hash, but it is still a header field.
    signed = bnv.build_positive_field_at_limit()
    r = verify(b"X-Junk: " + b"y" * (65537 - 8) + b"\r\n" + signed,
               full_chain=True)
    assert r.message == LONG, r


def test_fed_byte_at_a_time():
    msg = bnv.build_header_field_too_long()
    v = dkim2verify.MessageVerifier(DNS, full_chain=True,
                                    skip_timestamp_check=True)
    for i in range(0, len(msg), 7):
        v.feed(msg[i:i + 7])
    assert v.close().message == LONG


def test_malformed_wins_over_long():
    r = verify(bnv.build_multi_malformed_header_field_too_long(), full_chain=True)
    assert r.message == MALFORMED, r


def test_long_wins_over_instance_gap():
    r = verify(bnv.build_multi_header_field_too_long_instance_gap(),
               full_chain=True)
    assert r.message == LONG, r


def test_no_dkim2_field_is_none():
    r = verify(unfolded(70000) + b"\r\n" + PLAIN, full_chain=True)
    assert r.status == "none", r


# -- verifier, recipients -------------------------------------------------

@pytest.fixture
def lookups(monkeypatch):
    calls = []
    real = dkim2verify.lookup_public_key

    def counting(domain, selector, dns_data):
        calls.append(selector)
        return real(domain, selector, dns_data)
    monkeypatch.setattr(dkim2verify, "lookup_public_key", counting)
    return calls


@pytest.mark.parametrize("kw", MODES)
def test_hundred_recipients_pass(kw):
    assert verify(bnv.build_positive_hundred_recipients(), **kw).ok


@pytest.mark.parametrize("kw", MODES)
def test_hundred_and_one_recipients_permerror(kw, lookups):
    r = verify(bnv.build_too_many_recipients(), **kw)
    assert r.status == "permerror"
    assert r.message == TOO_MANY, r
    assert lookups == []


def test_too_many_recipients_not_prefetched():
    headers, _ = parse_message(bnv.build_too_many_recipients())
    sigs = dkim2verify.extract_sig_headers(headers)
    assert dkim2verify._key_names(sigs) == []


def _sig(n_rt, rt_entry=None, items=1):
    rt = [b64(f"<r{i}@example.com>".encode()) for i in range(n_rt)]
    if rt_entry is not None:
        rt[-1] = rt_entry
    s = ",".join(f"sel{i}:rsa-sha256:AAAA" for i in range(items))
    return (f"DKIM2-Signature: i=1; m=1; t=1; d=example.com; "
            f"mf={b64(b'<a@example.com>')}; rt={','.join(rt)}; s={s};")


def test_content_order():
    err = dkim2verify._sig_content_error
    assert err(_sig(100)) is None
    assert err(_sig(101)) == TOO_MANY
    # rt= syntax comes first ...
    assert err(_sig(101, rt_entry=b64(b"bare@example.com"))) == \
        "PERMERROR: DKIM2-Signature i=1 syntax error"
    # ... as do the s= values' syntax and the exploded flag at i=1 ...
    assert err(_sig(101).replace("AAAA", "!!!")) == \
        "PERMERROR: DKIM2-Signature i=1 syntax error"
    assert err(_sig(101).replace("s=", "f=exploded; s=")) == \
        "PERMERROR: DKIM2-Signature i=1 has an exploded flag"
    # ... then the count, before the duplicate Selector and the 8 limit.
    assert err(_sig(101, items=9)) == TOO_MANY
    dup = _sig(101).replace("s=sel0:rsa-sha256:AAAA",
                            "s=sel0:rsa-sha256:AAAA,sel0:rsa-sha256:AAAA")
    assert err(dup) == TOO_MANY


# -- signer ----------------------------------------------------------------

def test_signer_refuses_long_field():
    raw = PLAIN.replace(b"Subject: hi\r\n",
                        b"Subject: hi\r\n" + unfolded(65537) + b"\r\n")
    with pytest.raises(SigningRefused, match="^not signing: header field too long$"):
        sign(raw)
    sign(raw.replace(b"x\r\n", b"\r\n", 1))  # 65536: signed


def test_signer_malformed_before_long():
    raw = b"NoColonHere\r\n" + unfolded(65537) + b"\r\n" + PLAIN
    with pytest.raises(SigningRefused, match="malformed header field"):
        sign(raw)


def test_signer_recipient_limit():
    rcpts = [f"r{i}@example.com" for i in range(101)]
    with pytest.raises(SigningRefused, match="^not signing: more than 100 recipients$"):
        sign(PLAIN, rcptto=rcpts)
    out = sign(PLAIN, rcptto=rcpts[:100])
    assert verify(out, full_chain=True).ok


def test_signer_refuses_long_signature():
    rcpts = [f"{'a' * 700}{i}@example.com" for i in range(100)]
    with pytest.raises(SigningRefused, match="^not signing: DKIM2-Signature "
                       "would be longer than 65536 octets$"):
        sign(PLAIN, rcptto=rcpts)


# -- Message-Instance generator ----------------------------------------------

def _recipe(mi):
    import base64
    value = mi.split(": ", 1)[1]
    r = [p.strip()[2:] for p in value.split(";") if p.strip().startswith("r=")][0]
    return json.loads(base64.b64decode(r))


def test_generator_body_recipe_falls_back_to_null():
    hdrs = [b"From: a@example.com", b"Subject: s"]
    # 900 literal lines: under the 1000-line cap, over 64 KB of r=.
    prev = b"".join(b"%04d " % i + b"p" * 80 + b"\r\n" for i in range(900))
    cur = b"new body\r\n"
    recipe = build_recipes(hdrs, prev, hdrs, cur)
    assert isinstance(recipe["b"], list)
    assert len(b64json(recipe)) > 65536
    mi = build_message_instance(hdrs, cur, version=2, recipe=recipe)
    assert len(mi.encode()) <= 65536
    assert _recipe(mi) == {"b": None}
    # The caller's recipe is not changed.
    assert isinstance(recipe["b"], list)


def test_generator_small_recipe_unchanged():
    hdrs = [b"From: a@example.com"]
    recipe = build_recipes(hdrs, b"old\r\n", hdrs, b"new\r\n")
    mi = build_message_instance(hdrs, b"new\r\n", version=2, recipe=recipe)
    assert _recipe(mi) == recipe


def test_generator_header_recipe_too_long_fails():
    prev = [b"From: a@example.com", b"Subject: " + b"q" * 60000]
    cur = [b"From: a@example.com", b"Subject: short"]
    recipe = build_recipes(prev, b"body\r\n", cur, b"body\r\n")
    with pytest.raises(ValueError, match="^Message-Instance would be longer "
                       "than 65536 octets$"):
        build_message_instance(cur, b"body\r\n", version=2, recipe=recipe)


def test_generator_header_and_body_still_too_long_fails():
    prev = [b"From: a@example.com", b"Subject: " + b"q" * 60000]
    cur = [b"From: a@example.com", b"Subject: short"]
    pbody = b"".join(b"%04d " % i + b"p" * 80 + b"\r\n" for i in range(500))
    recipe = build_recipes(prev, pbody, cur, b"body\r\n")
    with pytest.raises(ValueError, match="Message-Instance would be longer"):
        build_message_instance(cur, b"body\r\n", version=2, recipe=recipe)


def test_over_item_limit_not_prefetched():
    nine = ",".join(f"s{i}:rsa-sha256:AA" for i in range(9))
    eight = ",".join(f"s{i}:rsa-sha256:AA" for i in range(8))
    sig = "DKIM2-Signature: i=1; m=1; d=d.example; s={};"
    assert dkim2verify._key_names([sig.format(nine)]) == []
    assert len(dkim2verify._key_names([sig.format(eight)])) == 8
