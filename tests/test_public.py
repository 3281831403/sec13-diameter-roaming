"""Public smoke tests for the Diameter roaming relay chain."""

from __future__ import annotations

import hashlib

import pytest

from diamroam import (
    STAGES,
    canonical_message,
    check_avps,
    check_proxy,
    check_routing,
    diameter_profile,
    digest_of,
    parse_message,
    run_diameter,
)

VALUES = {1: "alice", 264: "client.edge.example", 265: "10415", 283: "corp.example",
          284: "hss1.corp.example", 296: "edge.example"}


def avp(code=283, vendor=0, flags="M", value=None):
    return {
        "code": code,
        "vendor": vendor,
        "flags": flags,
        "value": VALUES.get(code, "corp.example") if value is None else value,
    }


def message(command="auth", request=True, hop=10, end=20, avps=None, route=None):
    return {
        "message": {"command": command, "request": request, "hop": hop, "end": end},
        "avps": [avp(283), avp(296), avp(264)] if avps is None else [dict(item) for item in avps],
        "route": [] if route is None else list(route),
    }


def parsed(raw):
    return parse_message(raw)


def checked(raw):
    return check_avps(parsed(raw))


def routed(raw):
    return check_routing(checked(raw))


def test_profile_table_and_canonical_digest():
    front = diameter_profile()
    assert front["commands"] == ["accounting", "auth", "credit-control"]
    assert front["vendors"] == [0, 9, 10415]
    assert front["codes"][283] == "destination-realm"
    assert front["vendor_codes"] == {"9": [1, 264], "10415": [265, 296]}
    assert front["peers"]["guest.example"] == ("hss2.guest.example", "degraded")
    assert front["max_routes"] == 7 and front["hop_window"] == 16
    assert front["stages"] == list(STAGES)
    with pytest.raises(ValueError):
        diameter_profile("half")

    assert canonical_message({"b": 1, "a": 2}) == b'{"a":2,"b":1}'
    raw = message()
    assert digest_of(raw) == hashlib.sha256(canonical_message(raw)).hexdigest()
    one = parsed(raw)
    assert one["state"] == "message" and one["stages"] == ["message"]
    assert one["command"] == "auth" and one["hop"] == 10 and one["end"] == 20
    assert one["route"] == [] and one["request"] is True


def test_message_envelope_and_command():
    with pytest.raises(ValueError):
        parsed(message(command="session"))
    with pytest.raises(ValueError):
        parsed(message(command="Auth"))
    with pytest.raises(ValueError):
        parsed(message(request="yes"))
    with pytest.raises(ValueError):
        parsed(message(hop=0))
    with pytest.raises(ValueError):
        parsed(message(end=0))
    with pytest.raises(ValueError):
        parsed(message(hop=4294967296))
    with pytest.raises(ValueError):
        parsed(dict(message(), extra=1))
    with pytest.raises(ValueError):
        parsed(message(avps=[]))
    with pytest.raises(ValueError):
        parsed(message(route=["corp.example", "corp.example"]))
    with pytest.raises(ValueError):
        parsed(message(route=["corp"]))

    assert parsed(message(command="accounting"))["command"] == "accounting"
    assert parsed(message(route=["h1.example"]))["route"] == ["h1.example"]
    with pytest.raises(ValueError):
        checked(message(avps=[avp(264, vendor=9, flags="VM")]))


def test_avp_flags_and_vendor_coupling():
    with pytest.raises(ValueError):
        checked(message(avps=[avp(283, flags="MV")]))
    with pytest.raises(ValueError):
        checked(message(avps=[avp(283, flags="P")]))
    with pytest.raises(ValueError):
        checked(message(avps=[avp(283, flags="V")]))
    with pytest.raises(ValueError):
        checked(message(avps=[avp(283, flags="MM")]))
    with pytest.raises(ValueError):
        checked(message(avps=[avp(283, flags="m")]))
    with pytest.raises(ValueError):
        checked(message(avps=[avp(283, vendor=10415, flags="M")]))

    vendor_ok = checked(message(avps=[avp(296, vendor=10415, flags="MV")]))
    assert vendor_ok["dropped"] == 0
    flagged = checked(message(avps=[avp(296, vendor=10415, flags="MV")]))
    assert flagged["avps"][0]["flags"] == "MV"


def test_unknown_codes_and_routing_realm():
    with pytest.raises(ValueError):
        checked(message(avps=[avp(283), avp(296), avp(264), avp(code=999, flags="M")]))
    dropped = checked(message(avps=[avp(283), avp(296), avp(264), avp(code=999, flags="")]))
    assert dropped["dropped"] == 1 and len(dropped["avps"]) == 3
    with pytest.raises(ValueError):
        checked(message(avps=[avp(283), avp(296), avp(code=999, vendor=7, flags="MV")]))

    with pytest.raises(ValueError):
        routed(message(avps=[avp(296), avp(264)]))
    with pytest.raises(ValueError):
        routed(message(avps=[avp(283), avp(264)]))
    with pytest.raises(ValueError):
        routed(message(avps=[avp(283, value="nowhere.test"), avp(296), avp(264)]))
    assert routed(message())["peer"] == "hss1.corp.example"
    assert routed(message())["stages"] == list(STAGES[:3])


def test_loop_degraded_peer_and_rollback():
    with pytest.raises(ValueError):
        routed(message(avps=[avp(283, value="corp.example"), avp(296, value="corp.example"), avp(264)]))
    with pytest.raises(ValueError):
        routed(message(command="auth", avps=[avp(283, value="guest.example"), avp(296), avp(264)]))
    assert routed(
        message(command="accounting", avps=[avp(283, value="guest.example"), avp(296), avp(264)])
    )["peer"] == "hss2.guest.example"

    with pytest.raises(ValueError):
        check_proxy(routed(message(hop=10, end=10)))
    with pytest.raises(ValueError):
        check_proxy(routed(message(hop=10, end=40)))
    with pytest.raises(ValueError):
        check_proxy(routed(message(avps=[avp(283), avp(296)])))
    eight = ["h%d.example" % index for index in range(8)]
    with pytest.raises(ValueError):
        check_proxy(routed(message(route=eight)))
    assert check_proxy(routed(message(hop=10, end=26)))["stages"] == list(STAGES[:4])

    out = run_diameter(dict(message(), extra=1))
    assert out["state"] == "rejected" and out["stage"] == "message"
    assert out["stages"] == ["message"]
    assert out["peer"] == "" and out["realm"] == "" and out["kept"] == 0
    assert out["decision"] == "" and out["digest"] == ""

    out = run_diameter(message(avps=[avp(283), avp(296), avp(code=999, flags="M")]))
    assert out["stage"] == "avps" and out["stages"] == list(STAGES[:2])
    out = run_diameter(message(avps=[avp(283, value="corp.example"), avp(296, value="corp.example"), avp(264)]))
    assert out["stage"] == "routing" and out["stages"] == list(STAGES[:3])
    out = run_diameter(message(hop=10, end=10))
    assert out["stage"] == "proxy" and out["stages"] == list(STAGES[:4])

    done = run_diameter(message())
    assert done["state"] == "published" and done["stages"] == list(STAGES)
    assert done["peer"] == "hss1.corp.example" and done["kept"] == 3
    assert done["decision"] == "relay" and done["digest"] == digest_of(message())
    with pytest.raises(ValueError):
        run_diameter(message(), "half")