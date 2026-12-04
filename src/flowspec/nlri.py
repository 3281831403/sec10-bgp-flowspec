"""BGP FlowSpec: NLRI components, action, rule MAC and admission state.

A rule is a semicolon separated key value string carrying ``afi``, ``nlri``,
``action``, ``seq`` and ``mac``.  The NLRI is a comma separated list of
components which are always canonicalised into the fixed order protocol,
then prefix, then port, regardless of the order in which they were written.

The MAC is HMAC-SHA256 over ``afi|nlri|action|seq`` where ``nlri`` is the
canonical comma joined ``name=value`` component string.  The full 64 hex
digest must compare equal.

``evaluate`` walks the ordered stages parse, afi, seq, action, mac, state
and settle; an earlier stage failure never enters a later stage and the
verdict record keeps only the marks already decided.
"""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import re

VERSION = "1"
MAX_FIELDS = 6
MAX_SEQ = 4294967295
PROTO_MAX = 255
PORT_MAX = 65535
PREFIX_LEN = 32
PREFIX_LEN_V6 = 128
MAX_RATE = 1000000
MAX_PARTS = 5
MIN_SECRET = 16
MAX_SECRET = 64
COMPONENTS = ("proto", "prefix", "port")
TYPE_ORDER = ("proto", "prefix", "port")
AFIS = (1, 2)
ACTIONS = ("accept", "discard")
RATE_ACTION = "rate-limit"
STATES = ("idle", "installed", "withdrawn", "rejected")
EVENTS = ("install", "withdraw", "reject")
TERMINAL = ("withdrawn", "rejected")
_FIELDS = ("afi", "nlri", "action", "seq", "mac")
_HEX = set("0123456789abcdef")
_DECIMAL = re.compile(r"[0-9]+\Z")
_ZH_PLAIN_ACTIONS = {"接受": "接受", "丢弃": "丢弃"}
_ZH_RATE_HEAD = "限速"
_ZH_STATES = {
    "空闲": "idle",
    "已安装": "installed",
    "已撤销": "withdrawn",
    "已拒绝": "rejected",
}
_ZH_EVENTS = {
    "安装": "install",
    "撤销": "withdraw",
    "拒绝": "reject",
}
_EN_TO_ZH_STATES = {en: zh for zh, en in _ZH_STATES.items()}
_ZH_AFIS = {"一": 1, "二": 2}
_TRANSITIONS = {
    ("idle", "install"): "installed",
    ("installed", "withdraw"): "withdrawn",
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


def _strict_decimal(text, maximum, minimum=0):
    """Parse a canonical decimal integer: ASCII digits, no leading zero."""
    if not isinstance(text, str) or _DECIMAL.fullmatch(text) is None:
        raise ValueError(_ERROR)
    if len(text) > 1 and text[0] == "0":
        raise ValueError(_ERROR)
    value = int(text)
    if not minimum <= value <= maximum:
        raise ValueError(_ERROR)
    return value


def _fields(text):
    """Split the rule surface into ``key=value`` segments.

    The five named segments are mandatory, duplicate keys and unknown /
    extra segments are rejected by the caller; the whole string holds at
    most ``MAX_FIELDS`` segments and every segment must be a non-empty
    key/value pair.
    """
    if not isinstance(text, str):
        raise ValueError(_ERROR)
    raw_parts = text.split(";")
    if len(raw_parts) > MAX_FIELDS:
        raise ValueError(_ERROR)
    fields = {}
    seen = []
    for part in raw_parts:
        part = part.strip()
        if not part:
            raise ValueError(_ERROR)
        key, separator, value = part.partition("=")
        key = key.strip().lower()
        value = value.strip()
        if not separator or not key or not value:
            raise ValueError(_ERROR)
        if key in fields:
            raise ValueError(_ERROR)
        fields[key] = value
        seen.append(key)
    return fields, tuple(sorted(seen))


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
        return ("proto", str(_strict_decimal(value, PROTO_MAX)))
    if name == "port":
        return ("port", str(_strict_decimal(value, PORT_MAX)))
    # Prefix: explicit address/length, host bits must be zero.
    if "/" not in value:
        raise ValueError(_ERROR)
    try:
        network = ipaddress.ip_network(value, strict=True)
    except ValueError:
        raise ValueError(_ERROR) from None
    if network.version == 4:
        max_prefix = PREFIX_LEN
    elif network.version == 6:
        max_prefix = PREFIX_LEN_V6
    else:  # pragma: no cover - ip_network only yields v4/v6
        raise ValueError(_ERROR)
    if network.prefixlen > max_prefix:
        raise ValueError(_ERROR)
    return ("prefix", str(network))


def parse_nlri(text):
    """Return the components in the fixed proto/prefix/port order.

    Components are comma separated, each kind appears at most once and the
    list holds one to five entries.  Writing the same components in a
    different order yields the same canonical tuple.
    """
    if not isinstance(text, str):
        raise ValueError(_ERROR)
    parsed = []
    names = []
    for part in text.split(","):
        part = part.strip()
        if not part:
            raise ValueError(_ERROR)
        pair = parse_component(part)
        if pair[0] in names:
            raise ValueError(_ERROR)
        names.append(pair[0])
        parsed.append(pair)
    if not 1 <= len(parsed) <= MAX_PARTS:
        raise ValueError(_ERROR)
    by_name = dict(parsed)
    return tuple((name, by_name[name]) for name in TYPE_ORDER if name in by_name)


def _canonical(pairs):
    return ",".join("%s=%s" % (name, value) for name, value in pairs)


def _parse_rate(value):
    return _strict_decimal(value, MAX_RATE, minimum=1)


def _parse_action(raw):
    """Validate and canonicalise the action segment.

    English tokens (the public API contract) are ``accept``, ``discard``
    and ``rate-limit=<n>``.  The Chinese wording from the rule criterion
    (``接受`` / ``丢弃`` / ``限速=<n>``) is accepted as an equivalent
    surface and keeps its vocabulary in the canonical action string so a
    MAC built over the written action still verifies.
    """
    if not isinstance(raw, str):
        raise ValueError(_ERROR)
    text = raw.strip()
    if not text:
        raise ValueError(_ERROR)
    lowered = text.lower()
    if lowered in ACTIONS:
        return lowered
    if text in _ZH_PLAIN_ACTIONS:
        return text
    head, separator, limit = text.partition("=")
    if not separator:
        raise ValueError(_ERROR)
    head_stripped = head.strip()
    if head_stripped.lower() == RATE_ACTION:
        rate = _parse_rate(limit.strip())
        return "%s=%d" % (RATE_ACTION, rate)
    if head_stripped == _ZH_RATE_HEAD:
        rate = _parse_rate(limit.strip())
        return "%s=%d" % (_ZH_RATE_HEAD, rate)
    raise ValueError(_ERROR)


def _parse_afi(value):
    if isinstance(value, bool):
        raise ValueError(_ERROR)
    if isinstance(value, int):
        afi = value
    elif isinstance(value, str):
        text = value.strip()
        if text in _ZH_AFIS:
            afi = _ZH_AFIS[text]
        elif re.fullmatch(r"[0-9]+\Z", text):
            if len(text) > 1 and text[0] == "0":
                raise ValueError(_ERROR)
            afi = int(text)
        else:
            raise ValueError(_ERROR)
    else:
        raise ValueError(_ERROR)
    if afi not in AFIS:
        raise ValueError(_ERROR)
    return afi


def parse_rule(text):
    """Return one rule with checked afi, NLRI, action, sequence and MAC."""
    fields, seen = _fields(text)
    if set(fields) != set(_FIELDS):
        raise ValueError(_ERROR)
    afi = _parse_afi(fields["afi"])
    nlri = parse_nlri(fields["nlri"])
    action = _parse_action(fields["action"])
    mac = fields["mac"].lower()
    if len(mac) != 64 or any(ch not in _HEX for ch in mac):
        raise ValueError(_ERROR)
    seq = _strict_decimal(fields["seq"], MAX_SEQ)
    return {
        "afi": afi,
        "nlri": nlri,
        "action": action,
        "seq": seq,
        "mac": mac,
        "fields": seen,
    }


def rule_mac(rule, secret):
    """Return the HMAC-SHA256 hex over ``afi|nlri|action|seq``."""
    if not isinstance(secret, str) or not MIN_SECRET <= len(secret) <= MAX_SECRET:
        raise ValueError(_ERROR)
    if not isinstance(rule, dict):
        raise ValueError(_ERROR)
    raw = "|".join((
        str(rule["afi"]),
        _canonical(rule["nlri"]),
        str(rule["action"]),
        str(rule["seq"]),
    )).encode("utf-8")
    return hmac.new(secret.encode("utf-8"), raw, hashlib.sha256).hexdigest()


def verify_mac(rule, secret):
    """Return True only when the whole 64 hex MAC matches."""
    if not isinstance(rule, dict):
        raise ValueError(_ERROR)
    given = rule.get("mac")
    if not isinstance(given, str):
        return False
    given = given.lower()
    if len(given) != 64 or any(ch not in _HEX for ch in given):
        return False
    expected = rule_mac(rule, secret)
    return hmac.compare_digest(given, expected)


def match_packet(rule, packet):
    """Return True when the packet satisfies every declared component.

    Every declared protocol / port / prefix must hold; a missing packet
    field, a non-matching value or a prefix outside the declared network
    means no match.  Prefixes are matched by network containment, never
    by string prefix.
    """
    if not isinstance(rule, dict) or not isinstance(packet, dict):
        raise ValueError(_ERROR)
    wanted = dict(rule["nlri"])
    if "proto" in wanted and packet.get("proto") != int(wanted["proto"]):
        return False
    if "port" in wanted and packet.get("port") != int(wanted["port"]):
        return False
    if "prefix" in wanted:
        try:
            address = ipaddress.ip_address(packet.get("addr"))
            network = ipaddress.ip_network(wanted["prefix"], strict=False)
            contained = address in network
        except (ValueError, TypeError):
            return False
        if not contained:
            return False
    return True


def _normalise_state(state):
    return _ZH_STATES.get(state, state) if isinstance(state, str) else state


def _normalise_event(event):
    return _ZH_EVENTS.get(event, event) if isinstance(event, str) else event


def admit_step(state, event):
    """Return the successor admission state.

    ``withdrawn`` and ``rejected`` are final and never migrate.  English
    and Chinese state/event wording are both accepted; the successor is
    returned in the same vocabulary as the supplied state.
    """
    if not isinstance(state, str) or not isinstance(event, str):
        raise ValueError(_ERROR)
    chinese_surface = state in _ZH_STATES
    en_state = _ZH_STATES.get(state, state)
    en_event = _ZH_EVENTS.get(event, event)
    if en_state not in STATES or en_event not in EVENTS:
        raise ValueError(_ERROR)
    if en_state in TERMINAL:
        raise ValueError(_ERROR)
    if en_state not in _NEED_STATE[en_event]:
        raise ValueError(_ERROR)
    try:
        settled = _TRANSITIONS[(en_state, en_event)]
    except KeyError:
        raise ValueError(_ERROR) from None
    if chinese_surface:
        return _EN_TO_ZH_STATES[settled]
    return settled


def _is_accept_action(action):
    return action in ("accept", "接受")


def evaluate(text, ctx):
    """Walk the ordered stages and return one atomic admission verdict.

    Stage order is parse, afi, seq, action, mac, state and settle.  Each
    stage only runs after the previous one passed; on failure the record
    keeps the marks already decided and the pipeline stops.
    """
    result = dict(_EMPTY)
    # Stage 1: parse (structural surface plus every static field rule).
    try:
        rule = parse_rule(text)
    except (ValueError, TypeError):
        return result
    if not isinstance(ctx, dict):
        return result
    try:
        state_in = ctx["state"]
        event_in = ctx["event"]
        secret = ctx["secret"]
        afi_in = ctx["afi"]
        last = ctx["last"]
    except (KeyError, TypeError):
        return result

    state = _normalise_state(state_in)
    event = _normalise_event(event_in)
    if state not in STATES or event not in EVENTS:
        return result
    if isinstance(afi_in, bool):
        return result
    if isinstance(afi_in, str):
        try:
            afi = _parse_afi(afi_in)
        except ValueError:
            return result
    elif isinstance(afi_in, int):
        afi = afi_in
    else:
        return result
    if afi not in AFIS:
        return result
    if isinstance(last, bool) or not isinstance(last, int) or not 0 <= last <= MAX_SEQ:
        return result

    # The current admission state is a context fact retained from here on.
    result["state"] = state_in
    # Stage 2: address family must match the admission context.
    result["stage"] = "afi"
    result["reason"] = "afi_mismatch"
    if rule["afi"] != afi:
        return result
    result["afi"] = rule["afi"]
    # Stage 3: sequence must be strictly greater than the last accepted.
    result["stage"] = "seq"
    result["reason"] = "replay"
    if rule["seq"] <= last:
        return result
    result["seq"] = rule["seq"]
    # Stage 4: accept-class actions never reach the forwarding table.
    result["stage"] = "action"
    result["reason"] = "unsafe_action"
    if _is_accept_action(rule["action"]):
        return result
    result["action"] = rule["action"]
    # Stage 5: full HMAC-SHA256 verification over all signed fields.
    result["stage"] = "mac"
    result["reason"] = "bad_mac"
    try:
        signed = verify_mac(rule, secret)
    except (ValueError, KeyError, TypeError):
        return result
    if not signed:
        return result
    result["mac_ok"] = True
    # Stage 6: admission state machine precondition.
    result["stage"] = "state"
    result["reason"] = "event_mismatch"
    if state not in _NEED_STATE[event]:
        return result
    result["stage"] = "transition"
    result["reason"] = "bad_transition"
    try:
        settled = admit_step(state_in, event_in)
    except ValueError:
        return result
    # Stage 7: settle the transition and admit the rule.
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
