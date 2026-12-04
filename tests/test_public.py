"""Public smoke tests for BGP FlowSpec rules."""

from __future__ import annotations

import hashlib
import hmac

import pytest

from flowspec import (
    admit_step,
    evaluate,
    match_packet,
    parse_component,
    parse_nlri,
    parse_rule,
    rule_mac,
    verify_mac,
)

SECRET = "flowspec-shared-secret"
NLRI = "proto=6,prefix=10.0.0.0/24,port=443"
CANON = "proto=6,prefix=10.0.0.0/24,port=443"
AFI = 1
SEQ = 7


def rule_text(afi=AFI, nlri=NLRI, action="rate-limit=1000", seq=SEQ, mac=None):
    if mac is None:
        raw = "|".join((str(afi), ",".join(
            "%s=%s" % pair for pair in parse_nlri(nlri)), action, str(seq)))
        mac = hmac.new(SECRET.encode("utf-8"), raw.encode("utf-8"),
                       hashlib.sha256).hexdigest()
    return "afi=%d; nlri=%s; action=%s; seq=%d; mac=%s" % (
        afi, nlri, action, seq, mac)


CTX = {"state": "idle", "event": "install", "secret": SECRET, "afi": AFI,
       "last": SEQ - 1}


def test_rule_surface_and_sequence() -> None:
    rule = parse_rule(rule_text())
    assert rule["fields"] == ("action", "afi", "mac", "nlri", "seq")
    assert (rule["afi"], rule["seq"], rule["action"]) == (1, SEQ,
                                                          "rate-limit=1000")
    assert rule["nlri"] == (("proto", "6"), ("prefix", "10.0.0.0/24"),
                            ("port", "443"))
    assert parse_rule(rule_text(action="discard"))["action"] == "discard"
    for bad in (
        rule_text(afi=3),
        rule_text().replace("seq=7", "seq=07"),
        rule_text().replace("seq=7", "seq=4294967296"),
        rule_text().replace("action=rate-limit=1000", "action=accept-all"),
        rule_text() + "; note=1",
        rule_text() + "; afi=2",
        rule_text().replace("mac=", "mac=z"),
    ):
        with pytest.raises(ValueError):
            parse_rule(bad)


def test_nlri_protocol_order_and_bounds() -> None:
    assert parse_nlri("port=443,proto=6") == (("proto", "6"), ("port", "443"))
    assert parse_nlri("proto=200") == (("proto", "200"),)
    assert parse_nlri("prefix=10.0.0.0/8") == (("prefix", "10.0.0.0/8"),)
    for bad in (
        "proto=6,proto=17",
        "proto=256",
        "proto=006",
        "port=65536",
        "prefix=10.0.0.1/24",
        "prefix=10.0.0.0/33",
        "proto=6,",
        "",
        ",".join(["proto=6", "port=1", "prefix=10.0.0.0/8", "port=2"]),
    ):
        with pytest.raises(ValueError):
            parse_nlri(bad)
    with pytest.raises(ValueError):
        parse_component("mtu=1500")


def test_action_bounds_and_mac_coverage() -> None:
    rule = parse_rule(rule_text())
    assert rule_mac(rule, SECRET) == rule["mac"]
    assert verify_mac(rule, SECRET) is True
    assert verify_mac(dict(rule, mac=rule["mac"].upper()), SECRET) is True
    assert verify_mac(dict(rule, action="discard"), SECRET) is False
    assert verify_mac(dict(rule, afi=2), SECRET) is False
    assert verify_mac(dict(rule, seq=8), SECRET) is False
    assert verify_mac(dict(rule, mac=rule["mac"][:32] + "f" * 32),
                      SECRET) is False
    assert parse_rule(rule_text(action="rate-limit=1"))["action"] == "rate-limit=1"
    for bad in ("rate-limit=0", "rate-limit=1000001", "rate-limit=0100",
                "rate-limit=abc", "rate-limit"):
        with pytest.raises(ValueError):
            parse_rule(rule_text(action=bad))


def test_match_packet_components() -> None:
    rule = parse_rule(rule_text())
    packet = {"proto": 6, "port": 443, "addr": "10.0.0.9"}
    assert match_packet(rule, packet) is True
    assert match_packet(rule, dict(packet, proto=17)) is False
    assert match_packet(rule, dict(packet, port=80)) is False
    assert match_packet(rule, dict(packet, addr="10.0.1.9")) is False
    assert match_packet(rule, dict(packet, addr="not-an-address")) is False
    only = parse_rule(rule_text(nlri="prefix=10.0.0.0/8"))
    assert match_packet(only, packet) is True


def test_ladder_and_pipeline() -> None:
    assert admit_step("idle", "install") == "installed"
    assert admit_step("installed", "withdraw") == "withdrawn"
    assert admit_step("installed", "reject") == "rejected"
    assert admit_step("idle", "reject") == "rejected"
    for event in ("install", "withdraw", "reject"):
        with pytest.raises(ValueError):
            admit_step("withdrawn", event)
        with pytest.raises(ValueError):
            admit_step("rejected", event)
    out = evaluate(rule_text(), dict(CTX))
    assert out == {
        "verdict": "allow",
        "stage": "settle",
        "reason": "",
        "afi": 1,
        "seq": SEQ,
        "action": "rate-limit=1000",
        "mac_ok": True,
        "state": "installed",
    }
    assert evaluate(rule_text(), dict(CTX, last=SEQ))["reason"] == "replay"
    assert evaluate(rule_text(), dict(CTX, afi=2))["reason"] == "afi_mismatch"
    assert evaluate(rule_text(action="accept"), dict(CTX))["reason"] == "unsafe_action"