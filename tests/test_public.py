"""Public acceptance tests for multi responder OCSP aggregation."""

from __future__ import annotations

import hashlib

import pytest

from ocspmulti import (
    STAGES,
    check_freshness,
    collect_responses,
    compile_request,
    profile,
    resolve_precedence,
    run_aggregate,
    verify_signatures,
)

SERIAL_A = "0a1b2c3d4e5f6071"
SERIAL_B = "1122334455667788"
NONCE = "abcdef0123456789"
KEY_HASH = "f" * 64
RESPONDERS = ["ocsp-a", "ocsp-b"]


def digest(responder, serial, status):
    material = "{}|{}|{}".format(responder, serial, status)
    return hashlib.sha256(material.encode("ascii")).hexdigest()[:32]


def document(**over):
    raw = {
        "serials": [SERIAL_A, SERIAL_B],
        "nonce": NONCE,
        "issuer_key_hash": KEY_HASH,
        "responders": list(RESPONDERS),
        "algorithms": ["ecdsa-sha256", "rsa-sha256"],
        "max_age": 600,
        "skew": 2,
    }
    raw.update(over)
    return {"ocsp": raw}


def entry(responder, serial, status, **over):
    raw = {
        "responder": responder,
        "serial": serial,
        "status": status,
        "this_update": 900,
        "next_update": 1600,
        "signature": {"algorithm": "rsa-sha256", "digest": digest(responder, serial, status)},
        "nonce": NONCE,
    }
    raw.update(over)
    return raw


def responses():
    return [
        entry("ocsp-a", SERIAL_A, "good"),
        entry("ocsp-b", SERIAL_B, "good"),
    ]


def ready(**over):
    return compile_request(document(**over))


def collected():
    return collect_responses(ready(), responses())


def verified():
    return verify_signatures(collected())


def test_request_serial_batch_shape():
    front = profile()
    assert front["stages"] == list(STAGES)
    assert front["serials"] == [1, 4]
    assert front["statuses"] == ["good", "revoked", "unknown"]
    assert front["rank"]["revoked"] > front["rank"]["good"]
    assert ready()["state"] == "ready"

    with pytest.raises(ValueError):
        compile_request(document(serials=[SERIAL_A.upper()]))
    with pytest.raises(ValueError):
        compile_request(document(serials=[SERIAL_A, SERIAL_A]))


def test_responder_and_collection_is_exact():
    rogue = collect_responses(ready(), [entry("ocsp-z", SERIAL_A, "good"), entry("ocsp-b", SERIAL_B, "good")])
    assert rogue["state"] == "skipped" and rogue["reason"] == "responder"

    with pytest.raises(ValueError):
        collect_responses(ready(), [entry("ocsp-a", "deadbeefdeadbeef", "good")])
    with pytest.raises(ValueError):
        collect_responses(
            ready(),
            [
                entry("ocsp-a", SERIAL_A, "good"),
                entry("ocsp-a", SERIAL_A, "revoked"),
                entry("ocsp-b", SERIAL_B, "good"),
            ],
        )
    assert collected()["state"] == "collected"


def test_signature_algorithm_and_digest():
    md5 = [
        entry("ocsp-a", SERIAL_A, "good", signature={"algorithm": "md5", "digest": digest("ocsp-a", SERIAL_A, "good")}),
        entry("ocsp-b", SERIAL_B, "good"),
    ]
    with pytest.raises(ValueError):
        verify_signatures(collect_responses(ready(), md5))

    tail = [
        entry(
            "ocsp-a",
            SERIAL_A,
            "good",
            signature={"algorithm": "rsa-sha256", "digest": digest("ocsp-a", SERIAL_A, "good")[:-4] + "0000"},
        ),
        entry("ocsp-b", SERIAL_B, "good"),
    ]
    wrong = verify_signatures(collect_responses(ready(), tail))
    assert wrong["state"] == "skipped" and wrong["reason"] == "signature"
    assert verified()["state"] == "verified"

    foreign = collect_responses(
        ready(),
        [
            entry("ocsp-a", SERIAL_A, "good", nonce="1111111111111111"),
            entry("ocsp-b", SERIAL_B, "good"),
        ],
    )
    state = verify_signatures(foreign)
    assert state["state"] == "skipped" and state["reason"] == "nonce"


def test_freshness_edges():
    expired = check_freshness(verified(), 1600)
    assert expired["state"] == "skipped" and expired["reason"] == "expired"

    early = check_freshness(verified(), 800)
    assert early["state"] == "skipped" and early["reason"] == "future"

    assert check_freshness(verified(), 1000)["state"] == "fresh"


def test_precedence_and_staple_decision():
    mixed = collect_responses(
        ready(),
        [
            entry("ocsp-a", SERIAL_A, "good"),
            entry("ocsp-b", SERIAL_A, "revoked"),
            entry("ocsp-b", SERIAL_B, "good"),
        ],
    )
    resolved = resolve_precedence(check_freshness(verify_signatures(mixed), 1000))
    assert resolved["selected"][0]["status"] == "revoked"
    assert resolved["selected"][1]["status"] == "good"

    done = run_aggregate(document(), responses(), 1000)
    assert done["state"] == "decided" and done["stages"] == list(STAGES)
    assert done["allowed"] is True and done["statuses"] == ["good", "good"]
    assert done["evidence"].startswith("ocsp_") and len(done["evidence"]) == 29
    assert done == run_aggregate(document(), responses(), 1000)

    blocked = run_aggregate(document(), responses(), 1600)
    assert blocked["state"] == "skipped" and blocked["reason"] == "expired"