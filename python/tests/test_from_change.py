"""-11 §11.2: a Message-Instance above m=1 with a Body Recipe other than the
Null Recipe must change From in the same instance, unless the From it keeps
is already Authentic for the hop that added it.  The verifier's side is in
the shared vectors (test_spec11_vectors.py); this is the signer's."""
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import spec07_env as E  # noqa: E402
from spec07_env import add_mi, message, replace_header, sign, verify  # noqa: E402

import dkim2sign  # noqa: E402

UNCHANGED = "Message-Instance m=2 From header field is unchanged"
LIST_FROM = replace_header(b"From", b"list@lists.example.org")


def _hop1(rcptto="list@lists.example.org"):
    return sign(message("A <a@example.com>"), "example.com", "a@example.com", [rcptto])


def _footer(headers, body):
    return headers, body + b"-- \r\nfooter\r\n"


def _list_signs(msg):
    return sign(msg, "example.org", "list@lists.example.org", ["b@example.net"])


def test_body_changed_from_kept_is_refused():
    with pytest.raises(dkim2sign.SigningRefused) as e:
        _list_signs(add_mi(_hop1(), _footer))
    assert str(e.value) == UNCHANGED


def test_body_and_from_changed_together_signs():
    out = _list_signs(add_mi(_hop1(), lambda h, b: _footer(*LIST_FROM(h, b))))
    assert verify(out).status == "pass"


def test_null_recipe_keeps_from():
    out = _list_signs(add_mi(_hop1(), recipe_json=b'{"b":null}'))
    assert verify(out, accept_localpass=["example.org"]).status == "localpass"


def test_header_change_keeps_from():
    out = _list_signs(add_mi(_hop1(), replace_header(b"Subject", b"[list] x")))
    assert verify(out).status == "pass"


def test_from_already_authentic_for_the_hop_signs():
    hop1 = _hop1("fwd@example.com")
    out = sign(add_mi(hop1, _footer), "example.com", "fwd@example.com", ["b@example.net"])
    assert verify(out).status == "pass"


def test_from_changed_in_a_later_instance_is_refused():
    msg = add_mi(add_mi(_hop1(), _footer), LIST_FROM)
    with pytest.raises(dkim2sign.SigningRefused) as e:
        _list_signs(msg)
    assert str(e.value) == UNCHANGED
    forced = sign(msg, "example.org", "list@lists.example.org", ["b@example.net"],
                  skip_from_check=True)
    assert verify(forced).message == f"PERMERROR: {UNCHANGED}"
