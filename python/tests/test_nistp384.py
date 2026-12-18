"""nistp384-sha384 (-11 §3.4, dkim2-dns-04 §4.2 and §4.3)."""
import base64
import json
import os
import subprocess
import sys

import pytest
from cryptography.hazmat.primitives import serialization

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.join(HERE, "..", "..")
sys.path.insert(0, os.path.join(HERE, ".."))
import dkim2sign  # noqa: E402
import dkim2verify  # noqa: E402
from dkim2verify import KeyRecordError, _parse_key_txt  # noqa: E402

KEYFILE = os.path.join(ROOT, "keys", "nistp384._domainkey.test1.dkim2.com.pem")
with open(os.path.join(ROOT, "dns.json")) as f:
    DNS = json.load(f)
RECORD = "".join(DNS["test1.dkim2.com"]["nistp384._domainkey"][0][1])
POINT = base64.b64decode(RECORD.split("p=")[1])


def _record(point: bytes) -> str:
    return "v=DKIM1; k=nistp384; p=" + base64.b64encode(point).decode()


def test_key_record():
    key, key_type = _parse_key_txt(RECORD)
    assert key_type == "nistp384"
    assert len(POINT) == 97 and POINT[0] == 4


def _compressed() -> bytes:
    return _parse_key_txt(RECORD)[0].public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.CompressedPoint)


def _spki() -> bytes:
    return _parse_key_txt(RECORD)[0].public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo)


@pytest.mark.parametrize("name,point", [
    ("x and y without the 0x04", POINT[1:]),
    ("a point off the curve", POINT[:-1] + bytes([POINT[-1] ^ 1])),
    ("all zero", bytes(97)),
    ("the point at infinity", b"\x00"),
    ("a compressed point", None),
    ("a SubjectPublicKeyInfo", None),
])
def test_malformed_key_record(name, point):
    if name == "a compressed point":
        point = _compressed()
    if name == "a SubjectPublicKeyInfo":
        point = _spki()
    with pytest.raises(KeyRecordError) as e:
        _parse_key_txt(_record(point))
    assert e.value.what == "is malformed"


def test_key_type_mismatch():
    """A nistp384 key under an rsa-sha256 item, and the other way round."""
    with open(os.path.join(ROOT, "vectors", "spec-11", "nistp384.eml"), "rb") as f:
        raw = f.read()
    r = dkim2verify.verify_message(
        raw.replace(b"nistp384:nistp384-sha384:", b"nistp384:rsa-sha256:"),
        DNS, skip_timestamp_check=True)
    assert r.message == ("PERMERROR: DKIM2-Signature i=1 public key nistp384 "
                         "algorithm mismatch")
    r = dkim2verify.verify_message(
        raw.replace(b"nistp384:nistp384-sha384:", b"sel1:nistp384-sha384:"),
        DNS, skip_timestamp_check=True)
    assert r.message == ("PERMERROR: DKIM2-Signature i=1 public key sel1 "
                         "algorithm mismatch")


def test_sign_and_verify(tmp_path):
    key, alg = dkim2sign.load_private_key(KEYFILE)
    assert alg == "nistp384-sha384"
    msg = tmp_path / "in.eml"
    msg.write_bytes(b"From: Author <a@test1.dkim2.com>\r\nTo: b@example.org\r\n"
                    b"Subject: p384\r\n\r\nhello\r\n")
    signed = subprocess.run(
        [sys.executable, os.path.join(HERE, "..", "dkim2sign.py"),
         "-s", "nistp384", "-d", "test1.dkim2.com", "-k", KEYFILE,
         "--mailfrom", "<a@test1.dkim2.com>", "--rcptto", "<b@example.org>",
         str(msg)], capture_output=True, check=True).stdout
    assert b"s=nistp384:nistp384-sha384:" in signed.replace(b"\r\n\t", b"").replace(b"\r\n ", b"")
    r = dkim2verify.verify_message(signed, DNS)
    assert r.status == "pass", r.errors
    # 96 octets: r || s.
    sig = dkim2sign.compute_signature([], [], "DKIM2-Signature: i=1; s=a:b:;\r\n", key, alg)
    assert len(sig) == 96
