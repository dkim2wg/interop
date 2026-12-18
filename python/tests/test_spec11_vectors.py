"""The shared -11 vectors every verifier judges the same way
(util/gen-spec11-vectors.pl, vectors/spec-11.json)."""
import json
import os
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import dkim2verify  # noqa: E402

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..")
VECTORS = os.path.join(ROOT, "vectors")
with open(os.path.join(VECTORS, "spec-11.json")) as f:
    CASES = json.load(f)["cases"]
with open(os.path.join(ROOT, "dns.json")) as f:
    DNS = json.load(f)


@pytest.mark.parametrize("case", CASES, ids=[c["name"] for c in CASES])
@pytest.mark.parametrize("walk", ("plan", "undo"))
def test_vector(case, walk):
    with open(os.path.join(VECTORS, case["file"]), "rb") as f:
        raw = f.read()
    r = dkim2verify.verify_message(raw, DNS, full_chain=True, walk=walk,
                                   skip_timestamp_check=True,
                                   accept_localpass=case.get("accept_localpass", ()))
    assert r.status == case["result"], r.errors
    if "detail" in case:
        assert r.message == case["detail"], r.errors
