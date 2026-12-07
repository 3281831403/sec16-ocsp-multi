"""Multi responder OCSP aggregation.

Six ordered stages: request, collection, signature verification, freshness,
status precedence and the staple decision.
"""

from __future__ import annotations

import hashlib
import re

ERROR = "invalid ocsp aggregate"
STAGES = ("request", "collect", "verify", "freshness", "precedence", "decide")
MAX_SERIALS = 4
MAX_RESPONSES = 8
MAX_RESPONDERS = 4
MAX_AGE = 3600
MIN_AGE = 60
ALGORITHMS = ("ecdsa-sha256", "rsa-sha256")
STATUSES = ("good", "revoked", "unknown")
RANK = {"good": 0, "unknown": 1, "revoked": 2}
SERIAL = re.compile(r"^[0-9a-f]{16}$")
HEX = re.compile(r"^[0-9a-f]{16}$")
IDENT = re.compile(r"^[A-Za-z0-9._-]{4,32}$")


def _fail():
    raise ValueError(ERROR)


def _text(value, limit, low=1):
    if not isinstance(value, str) or not value.isascii():
        _fail()
    if not low <= len(value) <= limit:
        _fail()
    return value


def _int(value, low, high):
    if isinstance(value, bool) or not isinstance(value, int):
        _fail()
    if not low <= value <= high:
        _fail()
    return value


def _items(value, low, high):
    if not isinstance(value, list) or not low <= len(value) <= high:
        _fail()
    return value


def _exact(value, keys):
    if not isinstance(value, dict) or set(value) != set(keys):
        _fail()
    return value


def _unique(values, allowed, limit):
    if not isinstance(values, list) or not 1 <= len(values) <= limit:
        _fail()
    seen = []
    for item in values:
        text = _text(item, 32)
        if text not in allowed or text in seen:
            _fail()
        seen.append(text)
    return seen


def _skip(stage, reason):
    return {
        "state": "skipped",
        "stage": stage,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "allowed": False,
        "reason": reason,
    }


def _rejected(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "allowed": False,
        "reason": reason,
    }


def profile():
    """Report stage order, batch bounds and status ranking."""
    return {
        "stages": list(STAGES),
        "serials": [1, MAX_SERIALS],
        "responses": [1, MAX_RESPONSES],
        "responders": [1, MAX_RESPONDERS],
        "statuses": list(STATUSES),
        "algorithms": list(ALGORITHMS),
        "rank": dict(RANK),
    }


def compile_request(document):
    """Validate the batched request the relying party will staple for."""
    if not isinstance(document, dict) or set(document) != {"ocsp"}:
        _fail()
    raw = _exact(
        document["ocsp"],
        ("serials", "nonce", "issuer_key_hash", "responders", "algorithms", "max_age", "skew"),
    )
    serials = []
    for item in _items(raw["serials"], 1, MAX_SERIALS):
        serial = _text(item, 16)
        if SERIAL.match(serial) is None:
            _fail()
        if serial in serials:
            _fail()
        serials.append(serial)
    nonce = _text(raw["nonce"], 16)
    if HEX.match(nonce) is None:
        _fail()
    key_hash = _text(raw["issuer_key_hash"], 64, 64)
    if not all(char in "0123456789abcdef" for char in key_hash):
        _fail()
    responders = []
    for item in _items(raw["responders"], 1, MAX_RESPONDERS):
        name = _text(item, 32)
        if IDENT.match(name) is None:
            _fail()
        if name in responders:
            _fail()
        responders.append(name)
    algorithms = _unique(raw["algorithms"], ALGORITHMS, len(ALGORITHMS))
    age = _int(raw["max_age"], MIN_AGE, MAX_AGE)
    skew = _int(raw["skew"], 0, 5)
    return {
        "state": "ready",
        "stage": "request",
        "stages": list(STAGES[:1]),
        "serials": serials,
        "nonce": nonce,
        "issuer_key_hash": key_hash,
        "responders": responders,
        "algorithms": algorithms,
        "max_age": age,
        "skew": skew,
    }


def collect_responses(ready, responses):
    """Collect responder answers and require one covering each requested serial."""
    if ready.get("state") != "ready":
        return ready
    entries = []
    for item in _items(responses, 1, MAX_RESPONSES):
        body = _exact(
            item,
            ("responder", "serial", "status", "this_update", "next_update", "signature", "nonce"),
        )
        who = _text(body["responder"], 32)
        if IDENT.match(who) is None:
            _fail()
        if who not in ready["responders"]:
            return _skip("collect", "responder")
        serial = _text(body["serial"], 16)
        if SERIAL.match(serial) is None or serial not in ready["serials"]:
            _fail()
        if (who, serial) in {(entry["responder"], entry["serial"]) for entry in entries}:
            _fail()
        status = _text(body["status"], 16)
        if status not in STATUSES:
            _fail()
        this_update = _int(body["this_update"], 0, 10 ** 9)
        next_update = _int(body["next_update"], 0, 10 ** 9)
        if next_update <= this_update:
            _fail()
        signature = _exact(body["signature"], ("algorithm", "digest"))
        nonce = _text(body["nonce"], 16)
        entries.append(
            {
                "responder": who,
                "serial": serial,
                "status": status,
                "this_update": this_update,
                "next_update": next_update,
                "signature": {"algorithm": signature["algorithm"], "digest": signature["digest"]},
                "nonce": nonce,
            }
        )
    covered = sorted({entry["serial"] for entry in entries})
    if set(covered) != set(ready["serials"]):
        return _skip("collect", "coverage")
    state = dict(ready)
    state.update(
        {
            "state": "collected",
            "stage": "collect",
            "stages": list(STAGES[:2]),
            "entries": entries,
        }
    )
    return state


def verify_signatures(collected):
    """Verify each responder signature and the echoed request nonce."""
    if collected.get("state") != "collected":
        return collected
    for entry in collected["entries"]:
        signature = _exact(entry["signature"], ("algorithm", "digest"))
        algorithm = _text(signature["algorithm"], 32)
        if algorithm not in collected["algorithms"]:
            _fail()
        digest = _text(signature["digest"], 64, 64)
        material = "{}|{}|{}".format(entry["responder"], entry["serial"], entry["status"])
        expected = hashlib.sha256(material.encode("ascii")).hexdigest()
        if digest != expected:
            return _skip("verify", "signature")
        if entry["nonce"] != collected["nonce"]:
            return _skip("verify", "nonce")
    state = dict(collected)
    state.update({"state": "verified", "stage": "verify", "stages": list(STAGES[:3])})
    return state


def check_freshness(verified, now):
    """Bound every answer on both sides of its validity interval."""
    if verified.get("state") != "verified":
        return verified
    stamp = _int(now, 0, 10 ** 9)
    for entry in verified["entries"]:
        if entry["this_update"] > stamp + verified["skew"]:
            return _skip("freshness", "future")
        if entry["next_update"] <= stamp:
            return _skip("freshness", "expired")
        if stamp - entry["this_update"] > verified["max_age"]:
            return _skip("freshness", "stale")
    state = dict(verified)
    state.update(
        {
            "state": "fresh",
            "stage": "freshness",
            "stages": list(STAGES[:4]),
            "now": stamp,
        }
    )
    return state


def resolve_precedence(fresh):
    """Pick one status per serial: revoked outranks unknown outranks good.

    Ties on rank are broken by the lexicographically smaller responder id.
    First-arrival order never decides the outcome.
    """
    if fresh.get("state") != "fresh":
        return fresh
    chosen = {}
    for entry in fresh["entries"]:
        serial = entry["serial"]
        current = chosen.get(serial)
        if current is None:
            chosen[serial] = entry
            continue
        candidate_rank = RANK[entry["status"]]
        current_rank = RANK[current["status"]]
        if candidate_rank > current_rank or (
            candidate_rank == current_rank and entry["responder"] < current["responder"]
        ):
            chosen[serial] = entry
    selected = [chosen[serial] for serial in fresh["serials"]]
    state = dict(fresh)
    state.update(
        {
            "state": "resolved",
            "stage": "precedence",
            "stages": list(STAGES[:5]),
            "selected": selected,
        }
    )
    return state


def decide(resolved):
    """Allow the staple only when every serial resolved to good."""
    if resolved.get("state") != "resolved":
        return resolved
    statuses = [entry["status"] for entry in resolved["selected"]]
    responders = [entry["responder"] for entry in resolved["selected"]]
    allowed = all(status == "good" for status in statuses)
    decision = {
        "state": "decided",
        "stage": "decide",
        "stages": list(STAGES),
        "allowed": allowed,
        "statuses": statuses,
        "responders": responders,
        "nonce": resolved["nonce"],
    }
    if not allowed:
        return decision
    material = "{}|{}".format(resolved["nonce"], "".join(statuses))
    digest = hashlib.sha256(material.encode("ascii")).hexdigest()[:24]
    decision["evidence"] = "ocsp_" + digest
    return decision


def run_aggregate(document, responses, now):
    """Drive request, collect, verify, freshness, precedence and decide."""
    try:
        ready = compile_request(document)
    except (ValueError, TypeError):
        return _rejected("request", "malformed_request")
    try:
        collected = collect_responses(ready, responses)
    except (ValueError, TypeError, KeyError):
        return _rejected("collect", "malformed_response")
    if collected["state"] != "collected":
        return collected
    try:
        verified = verify_signatures(collected)
    except (ValueError, TypeError, KeyError):
        return _rejected("verify", "malformed_signature")
    if verified["state"] != "verified":
        return verified
    try:
        fresh = check_freshness(verified, now)
    except (ValueError, TypeError, KeyError):
        return _rejected("freshness", "malformed_interval")
    if fresh["state"] != "fresh":
        return fresh
    resolved = resolve_precedence(fresh)
    try:
        return decide(resolved)
    except (ValueError, TypeError, KeyError):
        return _rejected("decide", "malformed_decision")