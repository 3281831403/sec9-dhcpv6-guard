"""Public smoke tests for the DHCPv6 message guard."""

from __future__ import annotations

import pytest

from dhcp6guard import (
    DUID_MIN,
    MAX_ELAPSED,
    OPTIONS,
    STAGES,
    build_message,
    decode_options,
    encode_option,
    guard_message,
    message_digest,
    open_guard_session,
    parameters,
    parse_message,
    validate_duid,
)

TXID = b"\x07\x08\x09"
CLIENT = (3).to_bytes(2, "big") + b"\x11" * 6
SERVER = (3).to_bytes(2, "big") + b"\x22" * 6


def duid(kind, body):
    return kind.to_bytes(2, "big") + body


def binding(t1=100, t2=200, nested=None):
    if nested is None:
        nested = encode_option(5, b"\x00" * 8)
    return (
        b"\x0a\x0b\x0c\x0d"
        + t1.to_bytes(4, "big")
        + t2.to_bytes(4, "big")
        + nested
    )


def domain_name(*labels):
    return b"".join(bytes([len(label)]) + label for label in labels) + b"\x00"


def datagram(options, kind=3, txid=TXID):
    return build_message(kind, txid, [bytes(item) for item in options])


def test_header_and_option_order_are_both_exact() -> None:
    with pytest.raises(ValueError):
        parse_message(b"\x01\x00")
    with pytest.raises(ValueError):
        parse_message(b"\x01" + TXID + b"\x00")
    repeated = [
        encode_option(1, CLIENT),
        encode_option(2, SERVER),
        encode_option(6, b"\x00\x17"),
        encode_option(6, b"\x00\x18"),
    ]
    verdict = guard_message(datagram(repeated))
    assert verdict["state"] == "rejected"
    assert verdict["stage"] == "canonical"


def test_identity_height_and_mutual_exclusion() -> None:
    with pytest.raises(ValueError):
        validate_duid(duid(1, b"\x00" * 4))
    same = [encode_option(1, CLIENT), encode_option(2, CLIENT)]
    verdict = guard_message(datagram(same))
    assert verdict["state"] == "rejected"
    assert verdict["stage"] == "identity"
    assert verdict["reason"] == "squatting_identity"


def test_timer_bounds_and_the_strict_gap() -> None:
    edge = [
        encode_option(1, CLIENT),
        encode_option(2, SERVER),
        encode_option(8, MAX_ELAPSED.to_bytes(2, "big")),
    ]
    assert guard_message(datagram(edge))["state"] == "guarded"
    over = [
        encode_option(1, CLIENT),
        encode_option(2, SERVER),
        encode_option(8, (MAX_ELAPSED + 1).to_bytes(2, "big")),
    ]
    assert guard_message(datagram(over))["reason"] == "bad_timer"
    equal = [
        encode_option(1, CLIENT),
        encode_option(2, SERVER),
        encode_option(3, binding(t1=300, t2=300)),
    ]
    verdict = guard_message(datagram(equal))
    assert (verdict["stage"], verdict["reason"]) == ("timers", "bad_timer")


def test_nested_binding_and_domain_order() -> None:
    broken = binding(nested=b"\x00\x05\x00")
    verdict = guard_message(
        datagram(
            [
                encode_option(1, CLIENT),
                encode_option(2, SERVER),
                encode_option(3, broken),
            ]
        )
    )
    assert (verdict["stage"], verdict["reason"]) == ("timers", "bad_timer")
    domains = domain_name(b"apple", b"example") + domain_name(b"Banana", b"example")
    session = open_guard_session(
        datagram(
            [
                encode_option(1, CLIENT),
                encode_option(2, SERVER),
                encode_option(24, domains),
            ]
        )
    )
    assert session["state"] == "guarded"
    assert session["domains"] == (b"apple.example", b"banana.example")


def test_digest_binds_the_transaction_id_and_request_needs_server() -> None:
    base = datagram([encode_option(1, CLIENT), encode_option(2, SERVER)])
    moved = datagram([encode_option(1, CLIENT), encode_option(2, SERVER)], txid=b"\x07\x08\x0a")
    assert message_digest(base) != message_digest(moved)
    assert message_digest(base) == message_digest(bytes(base))
    bare = datagram([encode_option(1, CLIENT)])
    verdict = guard_message(bare)
    assert (verdict["stage"], verdict["reason"]) == ("policy", "missing_serverid")
    info = guard_message(datagram([encode_option(1, CLIENT)], kind=11))
    assert info["state"] == "guarded"
    assert set(parameters()["message_types"]) == set(range(1, 12)) - {2, 4, 6, 8, 9, 10}
    assert STAGES[0] == "parse" and set(DUID_MIN) == {1, 2, 3, 4}
    assert decode_options(b"\x00\x01\x00\x00")[0]["code"] == OPTIONS["clientid"]