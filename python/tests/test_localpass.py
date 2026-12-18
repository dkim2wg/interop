"""-11 §13.1, §14.2: a message that verifies and has a signed Null Recipe is
a localpass when the verifier accepts every domain that set one, else a
PERMERROR naming the lowest instance whose domain it does not accept."""
import os
import subprocess
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import spec07_env as E  # noqa: E402
from spec07_env import add_mi, message, sign  # noqa: E402

import dkim2sign  # noqa: E402
import dkim2verify  # noqa: E402

NULL_B = b'{"b":null}'
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def _verify(msg, **kw):
    out = []
    for walk in ("plan", "undo"):
        r = dkim2verify.verify_message(msg, E.DNS, full_chain=True, walk=walk,
                                       skip_timestamp_check=True, **kw)
        out.append((r.ok, r.status, r.message, r.errors, r.null_recipes,
                    r.null_refused))
    assert out[0] == out[1], out
    return r


def _hop1():
    return sign(message(), "example.com", "a@example.com",
                ["list@lists.example.org"], skip_from_check=True)


def _one_null():
    """m=2 is a Null Recipe set by example.org."""
    return sign(add_mi(_hop1(), recipe_json=NULL_B), "example.org",
                "list@lists.example.org", ["b@example.net"],
                skip_upstream_check=True)


def _two_nulls():
    """m=2 is a Null Recipe set by example.org, m=3 one set by example.net."""
    return sign(add_mi(_one_null(), recipe_json=NULL_B), "example.net",
                "b@example.net", ["c@other.net"], skip_upstream_check=True)


def _refused(r, m, domain):
    error = f"PERMERROR: Message-Instance m={m} has a null recipe"
    assert r.status == "permerror" and not r.ok, (r.status, r.errors)
    assert r.message == error and r.errors == [error], r.errors
    assert r.null_refused == (m, domain), r.null_refused


def _localpass(r, m):
    assert r.status == "localpass" and not r.ok, (r.status, r.errors)
    assert r.message == f"Message-Instance m={m} has a null recipe"
    assert r.errors == [] and r.null_refused is None


@pytest.mark.parametrize("accept", [
    None, [], ["example.com"], ["org"], ["sub.example.org"],
    ["lists.example.org"], ["example.org.."], [".example.org"],
])
def test_unlisted_domain_is_a_permerror(accept):
    kw = {} if accept is None else {"accept_localpass": accept}
    _refused(_verify(_one_null(), **kw), 2, "example.org")


@pytest.mark.parametrize("accept", [
    ["example.org"], ["EXAMPLE.Org."], ("example.com", "example.org"),
    {"example.org"},
])
def test_listed_domain_is_a_localpass(accept):
    r = _verify(_one_null(), accept_localpass=accept)
    _localpass(r, 2)
    assert r.null_recipes == [(2, "example.org")]


def test_two_nulls_both_listed_names_the_lowest():
    r = _verify(_two_nulls(), accept_localpass=["example.net", "example.org"])
    _localpass(r, 2)
    assert r.null_recipes == [(2, "example.org"), (3, "example.net")]


def test_two_nulls_lower_listed_names_the_upper():
    _refused(_verify(_two_nulls(), accept_localpass=["example.org"]),
             3, "example.net")


def test_two_nulls_upper_listed_names_the_lower():
    _refused(_verify(_two_nulls(), accept_localpass=["example.net"]),
             2, "example.org")


def test_two_nulls_neither_listed_names_the_lowest():
    _refused(_verify(_two_nulls()), 2, "example.org")


def test_accept_any():
    r = _verify(_two_nulls(), accept_any_localpass=True)
    _localpass(r, 2)
    r = _verify(_two_nulls(), accept_any_localpass=True,
                accept_localpass=["example.org"])
    _localpass(r, 2)


def test_bad_signature_wins_over_an_unlisted_null():
    msg = _one_null().replace(b"body line", b"BODY line")
    for kw in ({}, {"accept_localpass": ["example.org"]},
               {"accept_any_localpass": True}):
        r = _verify(msg, **kw)
        assert r.status == "fail" and r.null_refused is None, r.errors
        assert not any("null recipe" in e for e in r.errors), r.errors


def test_unsigned_null_is_not_counted():
    unsigned = add_mi(_hop1(), recipe_json=NULL_B)
    r = _verify(unsigned, allow_unsigned_mi=True)
    assert r.ok and r.null_recipes == [] and r.null_refused is None, r.errors


def test_streaming_verifier_takes_the_list():
    def run(**kw):
        v = dkim2verify.MessageVerifier(E.DNS, full_chain=True,
                                        skip_timestamp_check=True, **kw)
        v.feed(_one_null())
        return v.close()
    _refused(run(), 2, "example.org")
    _localpass(run(accept_localpass=["example.org"]), 2)
    _localpass(run(accept_any_localpass=True), 2)


# --- the signer gate ----------------------------------------------------------

_FWD = ("example.net", "fwd@example.net", ["c@other.net"])


def test_signer_signs_over_a_listed_null():
    out = sign(_one_null(), *_FWD, accept_localpass=["Example.ORG."])
    assert out.startswith(b"DKIM2-Signature: i=3;")
    _localpass(_verify(out, accept_localpass=["example.org"]), 2)


@pytest.mark.parametrize("accept", [(), ["sub.example.org"], ["example.net"]])
def test_signer_refuses_an_unlisted_null(accept):
    with pytest.raises(dkim2sign.SigningRefused) as e:
        sign(_one_null(), *_FWD, accept_localpass=accept)
    assert str(e.value) == (
        "not signing: upstream DKIM2 chain result=permerror "
        "PERMERROR: Message-Instance m=2 has a null recipe, set by example.org")


def test_signer_names_the_refused_domain_of_two():
    with pytest.raises(dkim2sign.SigningRefused) as e:
        sign(_two_nulls(), "other.net", "c@other.net", ["d@example.com"],
             accept_localpass=["example.org"])
    assert str(e.value) == (
        "not signing: upstream DKIM2 chain result=permerror "
        "PERMERROR: Message-Instance m=3 has a null recipe, set by example.net")


def test_signer_signs_over_its_own_unsigned_null():
    out = sign(add_mi(_hop1(), recipe_json=NULL_B), "example.org",
               "list@lists.example.org", ["b@example.net"])
    _refused(_verify(out), 2, "example.org")


# --- the verifier CLI ---------------------------------------------------------

def _cli(*extra):
    return subprocess.run(
        [sys.executable, os.path.join(ROOT, "python", "dkim2verify.py"),
         os.path.join(ROOT, "vectors", "spec-11", "localpass.eml"),
         "--dns-json", os.path.join(ROOT, "dns.json"), "--ignore-timestamps",
         *extra], capture_output=True, text=True)


def test_cli_listed_exits_0():
    p = _cli("--accept-localpass", "dkim2.com",
             "--accept-localpass", "TEST2.dkim2.com.")
    assert p.returncode == 0, p.stdout + p.stderr
    assert p.stdout == "localpass (Message-Instance m=2 has a null recipe)\n"


@pytest.mark.parametrize("extra", [(), ("--accept-localpass", "dkim2.com")])
def test_cli_unlisted_exits_1(extra):
    p = _cli(*extra)
    assert p.returncode == 1, p.stdout + p.stderr
    assert p.stdout.endswith(
        "\nERROR: PERMERROR: Message-Instance m=2 has a null recipe\n"), p.stdout
