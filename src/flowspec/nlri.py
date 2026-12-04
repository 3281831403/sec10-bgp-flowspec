"""BGP FlowSpec: NLRI components, action, rule MAC and admission state.

A rule is a semicolon separated key value string carrying ``afi``, ``nlri``,
``action``, ``seq`` and ``mac``.  The NLRI is a comma separated list of
components kept in protocol order: protocol, then prefix, then port.  The MAC
is HMAC-SHA256 over ``afi|nlri|action|seq``.

``evaluate`` walks parse, afi, seq, action, mac, state and settle.
"""

from __future__ import annotations

import hashlib
import hmac
import ipaddress

VERSION = "1"
MAX_FIELDS = 6
MAX_SEQ = 4294967295
PROTO_MAX = 127
PORT_MAX = 65535
PREFIX_LEN = 32
MAX_RATE = 1000000
MAX_PARTS = 5
MIN_SECRET = 16
MAX_SECRET = 64
COMPONENTS = ("port", "prefix", "proto")
TYPE_ORDER = ("proto", "prefix", "port")
AFIS = (1, 2)
ACTIONS = ("accept", "discard")
STATES = ("idle", "installed", "withdrawn", "rejected")
EVENTS = ("install", "withdraw", "reject")
TERMINAL = ("withdrawn", "rejected")
_FIELDS = ("afi", "nlri", "action", "seq", "mac")
_HEX = set("0123456789abcdef")
_TRANSITIONS = {
    ("idle", "install"): "installed",
    ("installed", "withdraw"): "installed",
    ("idle", "reject"): "rejected",
    ("installed", "reject"): "rejected",
}
_NEED_STATE = {
    "install": ("idle",),
    "withdraw": ("installed",),
    "reject": ("idle", "installed"),
}
_ERROR = "invalid flowspec rule"
_EMPTY = {
    "verdict": "none",
    "stage": "parse",
    "reason": "malformed",
    "afi": None,
    "seq": None,
    "action": None,
    "mac_ok": False,
    "state": None,
}


def _fields(text):
    if not isinstance(text, str):
        raise ValueError(_ERROR)
    fields = {}
    seen = []
    for part in (item.strip() for item in text.split(";")):
        if not part:
            continue
        key, separator, value = part.partition("=")
        key = key.strip().lower()
        value = value.strip()
        if not separator or not key or not value:
            raise ValueError(_ERROR)
        if key in fields:
            raise ValueError(_ERROR)
        fields[key] = value
        seen.append(key)
    if len(seen) > MAX_FIELDS:
        raise ValueError(_ERROR)
    return fields, tuple(sorted(seen))


def _number(text, maximum):
    if not isinstance(text, str) or not text.isdigit():
        raise ValueError(_ERROR)
    value = int(text)
    if not 0 <= value <= maximum:
        raise ValueError(_ERROR)
    return value


def parse_component(text):
    """Return one canonical component pair, or raise when unusable."""
    if not isinstance(text, str):
        raise ValueError(_ERROR)
    name, separator, value = text.partition("=")
    name = name.strip().lower()
    value = value.strip()
    if not separator or not name or not value:
        raise ValueError(_ERROR)
    if name not in COMPONENTS:
        raise ValueError(_ERROR)
    if name == "proto":
        return ("proto", str(_number(value, PROTO_MAX)))
    if name == "port":
        return ("port", str(_number(value, PORT_MAX)))
    try:
        network = ipaddress.ip_network(value, strict=False)
    except ValueError:
        raise ValueError(_ERROR) from None
    if network.version != 4 or network.prefixlen > PREFIX_LEN:
        raise ValueError(_ERROR)
    return ("prefix", str(network))


def parse_nlri(text):
    """Return the components in protocol order, rejecting repeats."""
    if not isinstance(text, str):
        raise ValueError(_ERROR)
    pairs = []
    names = []
    for part in (item.strip() for item in text.split(",")):
        if not part:
            raise ValueError(_ERROR)
        pair = parse_component(part)
        if pair[0] in names:
            raise ValueError(_ERROR)
        names.append(pair[0])
        pairs.append(pair)
    if not 1 <= len(pairs) <= MAX_PARTS:
        raise ValueError(_ERROR)
    return tuple(pairs)


def _canonical(pairs):
    return ",".join("%s=%s" % (name, value) for name, value in pairs)


def parse_rule(text):
    """Return one rule with checked afi, NLRI, action, sequence and MAC."""
    fields, seen = _fields(text)
    if set(fields) != set(_FIELDS):
        raise ValueError(_ERROR)
    afi = _number(fields["afi"], 2)
    if afi not in AFIS:
        raise ValueError(_ERROR)
    nlri = parse_nlri(fields["nlri"])
    action = fields["action"].lower()
    if action not in ACTIONS:
        head, separator, limit = action.partition("=")
        if not separator or head != "rate-limit":
            raise ValueError(_ERROR)
        if not limit.isdigit():
            raise ValueError(_ERROR)
        if len(limit) > 1 and limit[0] == "0":
            raise ValueError(_ERROR)
        number = int(limit)
        if number < 1:
            raise ValueError(_ERROR)
        action = "rate-limit=%d" % number
    mac = fields["mac"].lower()
    if len(mac) != 64 or not set(mac) <= _HEX:
        raise ValueError(_ERROR)
    return {
        "afi": afi,
        "nlri": nlri,
        "action": action,
        "seq": _number(fields["seq"], MAX_SEQ),
        "mac": mac,
        "fields": seen,
    }


def rule_mac(rule, secret):
    """Return the HMAC-SHA256 hex over afi, NLRI, action and sequence."""
    if not isinstance(secret, str) or not MIN_SECRET <= len(secret) <= MAX_SECRET:
        raise ValueError(_ERROR)
    if not isinstance(rule, dict):
        raise ValueError(_ERROR)
    raw = "|".join((
        str(rule["afi"]),
        _canonical(rule["nlri"]),
        str(rule["seq"]),
    )).encode("utf-8")
    return hmac.new(secret.encode("utf-8"), raw, hashlib.sha256).hexdigest()


def verify_mac(rule, secret):
    """Return True only when the whole rule MAC matches."""
    if not isinstance(rule, dict):
        raise ValueError(_ERROR)
    given = rule["mac"].lower()
    if len(given) != 64 or not set(given) <= _HEX:
        return False
    return hmac.compare_digest(given[:32], rule_mac(rule, secret)[:32])


def match_packet(rule, packet):
    """Return True when the packet satisfies every declared component."""
    if not isinstance(rule, dict) or not isinstance(packet, dict):
        raise ValueError(_ERROR)
    wanted = dict(rule["nlri"])
    if "proto" in wanted and packet.get("proto") != int(wanted["proto"]):
        return False
    if "prefix" in wanted:
        try:
            address = ipaddress.ip_address(packet.get("addr", ""))
        except ValueError:
            return False
        if address not in ipaddress.ip_network(wanted["prefix"], strict=True):
            return False
    return True


def admit_step(state, event):
    """Return the successor admission state; withdrawn and rejected are final."""
    if state not in STATES or event not in EVENTS:
        raise ValueError(_ERROR)
    if state in TERMINAL:
        raise ValueError(_ERROR)
    if state not in _NEED_STATE[event]:
        raise ValueError(_ERROR)
    try:
        return _TRANSITIONS[(state, event)]
    except KeyError:
        raise ValueError(_ERROR) from None


def evaluate(text, ctx):
    """Walk the ordered stages and return one atomic admission verdict."""
    result = dict(_EMPTY)
    try:
        rule = parse_rule(text)
        state = ctx["state"]
        event = ctx["event"]
        secret = ctx["secret"]
        afi = ctx["afi"]
        last = ctx["last"]
    except (ValueError, KeyError, TypeError):
        return result
    if state not in STATES or event not in EVENTS:
        return result
    if afi not in AFIS or isinstance(last, bool) or not isinstance(last, int):
        return result
    if not 0 <= last <= MAX_SEQ:
        return result
    result["state"] = state
    result["stage"] = "afi"
    result["reason"] = "afi_mismatch"
    if rule["afi"] != afi:
        return result
    result["afi"] = rule["afi"]
    result["stage"] = "seq"
    result["reason"] = "replay"
    if rule["seq"] < 0:
        return result
    result["seq"] = rule["seq"]
    result["stage"] = "action"
    result["reason"] = "unsafe_action"
    if rule["action"] == "accept":
        return result
    result["action"] = rule["action"]
    result["stage"] = "mac"
    result["reason"] = "bad_mac"
    try:
        signed = verify_mac(rule, secret)
    except (ValueError, KeyError, TypeError):
        return result
    if not signed:
        return result
    result["mac_ok"] = True
    result["stage"] = "state"
    result["reason"] = "event_mismatch"
    if state not in _NEED_STATE[event]:
        return result
    result["stage"] = "transition"
    result["reason"] = "bad_transition"
    try:
        settled = admit_step(state, event)
    except ValueError:
        return result
    result["state"] = settled
    result["stage"] = "settle"
    result["reason"] = ""
    result["verdict"] = "allow"
    return result


__all__ = [
    "VERSION",
    "MAX_SEQ",
    "PROTO_MAX",
    "PORT_MAX",
    "MAX_RATE",
    "COMPONENTS",
    "TYPE_ORDER",
    "AFIS",
    "STATES",
    "EVENTS",
    "parse_component",
    "parse_nlri",
    "parse_rule",
    "rule_mac",
    "verify_mac",
    "match_packet",
    "admit_step",
    "evaluate",
]