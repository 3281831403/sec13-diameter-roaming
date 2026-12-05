"""Diameter roaming: message envelope, AVP flags, realm routing and proxy hops."""

from __future__ import annotations

import hashlib
import json

ERROR = "invalid diameter message"
STAGES = ("message", "avps", "routing", "proxy", "verdict")
COMMANDS = ("accounting", "auth", "credit-control")
VENDORS = (0, 9, 10415)
CODES = {
    1: "user-name",
    264: "origin-host",
    265: "supported-vendor",
    283: "destination-realm",
    284: "destination-host",
    296: "origin-realm",
}
VENDOR_CODES = {"9": (1, 264), "10415": (265, 296)}
PEERS = {
    "corp.example": ("hss1.corp.example", "active"),
    "guest.example": ("hss2.guest.example", "degraded"),
    "iot.corp.example": ("hss3.iot.example", "active"),
}
FLAGS = "MPV"
MAX32 = 4294967295
MAX_AVPS = 12
MAX_ROUTES = 7
HOP_WINDOW = 16
LABEL_CHARS = "abcdefghijklmnopqrstuvwxyz0123456789-"
TEXT_CHARS = "abcdefghijklmnopqrstuvwxyz0123456789.-_"


def _text(value, limit):
    if not isinstance(value, str) or not value.isascii():
        raise ValueError(ERROR)
    if not 1 <= len(value) <= limit:
        raise ValueError(ERROR)
    return value


def _count(value, low, high):
    if not isinstance(value, int) or isinstance(value, bool):
        raise ValueError(ERROR)
    if not low <= value <= high:
        raise ValueError(ERROR)
    return value


def _host(value):
    text = _text(value, 128)
    labels = text.split(".")
    if not 2 <= len(labels) <= 4:
        raise ValueError(ERROR)
    for label in labels:
        if not 1 <= len(label) <= 63:
            raise ValueError(ERROR)
        if any(char not in LABEL_CHARS for char in label):
            raise ValueError(ERROR)
        if label.startswith("-") or label.endswith("-"):
            raise ValueError(ERROR)
    return text


def _flags(value):
    if not isinstance(value, str) or not value.isascii():
        raise ValueError(ERROR)
    if len(value) > len(FLAGS):
        raise ValueError(ERROR)
    text = value
    if len(set(text)) != len(text):
        raise ValueError(ERROR)
    if any(char not in FLAGS for char in text):
        raise ValueError(ERROR)
    # Flags must keep the mandatory, protected, vendor ordering: M before P before V.
    indices = [FLAGS.index(char) for char in text]
    if indices != sorted(indices):
        raise ValueError(ERROR)
    # The protected bit is only allowed together with the mandatory bit.
    if "P" in text and "M" not in text:
        raise ValueError(ERROR)
    return text


def _value_for(code, value):
    if code in (283, 296, 264, 284):
        return _host(value)
    if code == 265:
        text = _text(value, 10)
        if not text.isdigit():
            raise ValueError(ERROR)
        return text
    text = _text(value, 64)
    if any(char not in TEXT_CHARS for char in text):
        raise ValueError(ERROR)
    return text


def canonical_message(message):
    """Serialize a submitted message into comparable canonical bytes."""
    return json.dumps(
        message,
        ensure_ascii=True,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("ascii")


def digest_of(message):
    """Derive the lowercase hexadecimal digest of a submitted message."""
    return hashlib.sha256(canonical_message(message)).hexdigest()


def diameter_profile(policy="strict"):
    """Report the command and flag vocabulary, the peers and the budgets."""
    if policy not in ("relaxed", "strict"):
        raise ValueError(ERROR)
    return {
        "policy": policy,
        "commands": list(COMMANDS),
        "vendors": list(VENDORS),
        "codes": dict(CODES),
        "vendor_codes": {name: list(items) for name, items in VENDOR_CODES.items()},
        "peers": {name: (row[0], row[1]) for name, row in PEERS.items()},
        "max_avps": MAX_AVPS,
        "max_routes": MAX_ROUTES,
        "hop_window": HOP_WINDOW,
        "stages": list(STAGES),
    }


def parse_message(raw):
    """Check the envelope, the command, the hop identifiers and the avp list."""
    if not isinstance(raw, dict):
        raise ValueError(ERROR)
    if set(raw) != {"message", "avps", "route"}:
        raise ValueError(ERROR)
    message = raw["message"]
    if not isinstance(message, dict) or set(message) != {"command", "request", "hop", "end"}:
        raise ValueError(ERROR)
    command = _text(message["command"], 24)
    if command not in COMMANDS:
        raise ValueError(ERROR)
    if not isinstance(message["request"], bool):
        raise ValueError(ERROR)
    if not isinstance(raw["avps"], list) or not 1 <= len(raw["avps"]) <= MAX_AVPS:
        raise ValueError(ERROR)
    if not isinstance(raw["route"], list):
        raise ValueError(ERROR)
    route = [_host(item) for item in raw["route"]]
    if len(set(route)) != len(route):
        raise ValueError(ERROR)
    return {
        "state": "message",
        "stage": "message",
        "stages": list(STAGES[:1]),
        "source": raw,
        "command": command,
        "request": message["request"],
        "hop": _count(message["hop"], 1, MAX32),
        "end": _count(message["end"], 1, MAX32),
        "avps": [],
        "dropped": 0,
        "route": route,
        "peer": "",
        "realm": "",
    }


def check_avps(state):
    """Check the AVP flags, the vendor coupling and the unknown code policy."""
    if state.get("state") != "message":
        return state
    raw = state["source"]["avps"]
    kept = []
    dropped = 0
    for entry in raw:
        if not isinstance(entry, dict) or set(entry) != {"code", "vendor", "flags", "value"}:
            raise ValueError(ERROR)
        code = _count(entry["code"], 1, 16777215)
        vendor = _count(entry["vendor"], 0, 65535)
        flags = _flags(entry["flags"])
        # The vendor bit and the vendor number must stand or fall together.
        if ("V" in flags) != (vendor != 0):
            raise ValueError(ERROR)
        if vendor == 0:
            known = code in CODES
        elif vendor in VENDORS:
            known = code in VENDOR_CODES[str(vendor)]
        else:
            known = False
        if not known:
            # An unknown mandatory attribute is refused; optional ones are dropped.
            if "M" in flags:
                raise ValueError(ERROR)
            dropped += 1
            continue
        kept.append(
            {
                "code": code,
                "vendor": vendor,
                "flags": flags,
                "value": _value_for(code, entry["value"]),
            }
        )
    out = dict(state)
    out["avps"] = kept
    out["dropped"] = dropped
    out["state"] = "avps"
    out["stage"] = "avps"
    out["stages"] = list(STAGES[:2])
    return out


def check_routing(state):
    """Resolve the destination realm, refuse self loops and gate degraded peers."""
    if state.get("state") != "avps":
        return state
    by_code = {item["code"]: item["value"] for item in state["avps"] if item["vendor"] == 0}
    # Both the destination realm and the origin realm attributes are required.
    if 283 not in by_code or 296 not in by_code:
        raise ValueError(ERROR)
    destination = by_code[283]
    origin = by_code[296]
    # Equal realms, or a realm already seen on the route record, means a loop.
    if destination == origin:
        raise ValueError(ERROR)
    if destination in state["route"]:
        raise ValueError(ERROR)
    if destination not in PEERS:
        raise ValueError(ERROR)
    peer, status = PEERS[destination]
    # Degraded visitor peers only accept accounting traffic.
    if status == "degraded" and state["command"] != "accounting":
        raise ValueError(ERROR)
    out = dict(state)
    out["realm"] = destination
    out["peer"] = peer
    out["origin"] = origin
    out["state"] = "routing"
    out["stage"] = "routing"
    out["stages"] = list(STAGES[:3])
    return out


def check_proxy(state):
    """Check the hop window, the route budget and the origin host attribute."""
    if state.get("state") != "routing":
        return state
    hop = state["hop"]
    end = state["end"]
    # The end-to-end identifier must stay strictly ahead within the hop window.
    if end <= hop or end - hop > HOP_WINDOW:
        raise ValueError(ERROR)
    if len(state["route"]) > MAX_ROUTES:
        raise ValueError(ERROR)
    if not any(item["code"] == 264 and item["vendor"] == 0 for item in state["avps"]):
        raise ValueError(ERROR)
    out = dict(state)
    out["routes"] = len(state["route"])
    out["state"] = "proxied"
    out["stage"] = "proxy"
    out["stages"] = list(STAGES[:4])
    return out


def _reject(stage, reason):
    cut = STAGES.index(stage) + 1
    return {
        "state": "rejected",
        "stage": stage,
        "reason": reason,
        "stages": list(STAGES[:cut]),
        "peer": "",
        "realm": "",
        "kept": 0,
        "dropped": 0,
        "decision": "",
        "digest": "",
    }


def run_diameter(raw, policy="strict"):
    """Walk message, avps, routing, proxy and verdict."""
    if policy not in ("relaxed", "strict"):
        raise ValueError(ERROR)
    if not isinstance(raw, dict):
        return _reject("message", "malformed_message")
    try:
        parsed = parse_message(raw)
    except ValueError:
        return _reject("message", "malformed_message")
    try:
        checked = check_avps(parsed)
    except ValueError:
        return _reject("avps", "avp_refused")
    try:
        routed = check_routing(checked)
    except ValueError:
        return _reject("routing", "routing_refused")
    try:
        proxied = check_proxy(routed)
    except ValueError:
        return _reject("proxy", "hop_refused")
    return {
        "state": "published",
        "stage": "verdict",
        "reason": "",
        "stages": list(STAGES),
        "peer": proxied["peer"],
        "realm": proxied["realm"],
        "origin": proxied["origin"],
        "command": proxied["command"],
        "hop": proxied["hop"],
        "end": proxied["end"],
        "kept": len(proxied["avps"]),
        "dropped": proxied["dropped"],
        "routes": proxied["routes"],
        "policy": policy,
        "decision": "relay",
        "digest": digest_of(raw),
    }