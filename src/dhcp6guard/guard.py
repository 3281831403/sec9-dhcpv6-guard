"""DHCPv6 message guard.

A relay or snooping port hands a raw DHCPv6 datagram to the guard.  The guard
walks it through six ordered stages -- header parse, canonical option ordering,
identity, timers, policy, verdict -- and stops at the first stage that refuses
the message, leaving no digest behind.

Wire shape: one message type byte, a three byte transaction id, then options.
Each option is a two byte code, a two byte length and its value.  Option codes
are unique and strictly ascending; a value that carries its own option list
(the IA_NA binding) repeats the same ordering rule one level down.  The domain
search list is a sequence of wire encoded names whose labels are compared in
lower case and must be strictly ascending.
"""

from __future__ import annotations

import hashlib

ERROR = "invalid dhcpv6 message"

MAX_MESSAGE = 1024
MAX_ELAPSED = 3600
MAX_OPTIONS = 8
MAX_DOMAINS = 4

STAGES = ["parse", "canonical", "identity", "timers", "policy", "verdict"]

MESSAGE_TYPES = {
    1: "SOLICIT",
    3: "REQUEST",
    5: "RENEW",
    7: "RELEASE",
    11: "INFO-REQUEST",
}

OPTIONS = {
    "clientid": 1,
    "serverid": 2,
    "ia_na": 3,
    "oro": 6,
    "elapsed": 8,
    "dns": 23,
    "domain": 24,
}

DUID_MIN = {1: 6, 2: 6, 3: 4, 4: 18}

POLICY_REQUIRED = {
    1: ("clientid",),
    3: ("clientid", "serverid"),
    5: ("clientid", "serverid"),
    7: ("clientid", "serverid"),
    11: ("clientid",),
}


def parameters():
    """Sizes and tables the guard works with."""
    return {
        "max_message": MAX_MESSAGE,
        "max_elapsed": MAX_ELAPSED,
        "max_options": MAX_OPTIONS,
        "max_domains": MAX_DOMAINS,
        "duid_min": dict(DUID_MIN),
        "message_types": dict(MESSAGE_TYPES),
        "options": dict(OPTIONS),
        "stages": list(STAGES),
    }


def encode_option(code, value):
    """Build one option record; the length field always matches the value."""
    if not isinstance(code, int) or code < 1 or code > 0xFFFF:
        raise ValueError(ERROR)
    data = bytes(value)
    if len(data) > 0xFFFF:
        raise ValueError(ERROR)
    return code.to_bytes(2, "big") + len(data).to_bytes(2, "big") + data


def _scan(blob):
    """Split an option stream into records without judging their order."""
    data = bytes(blob)
    items = []
    pos = 0
    while pos < len(data):
        if pos + 4 > len(data):
            raise ValueError(ERROR)
        code = int.from_bytes(data[pos : pos + 2], "big")
        size = int.from_bytes(data[pos + 2 : pos + 4], "big")
        pos += 4
        if pos + size > len(data):
            raise ValueError(ERROR)
        items.append({"code": code, "value": data[pos : pos + size]})
        pos += size
    return items


def decode_options(blob):
    """Option records in wire order, refusing repeats and short counts."""
    items = _scan(blob)
    last = 0
    for item in items:
        if item["code"] <= last:
            raise ValueError(ERROR)
        last = item["code"]
    if len(items) > MAX_OPTIONS:
        raise ValueError(ERROR)
    return items


def parse_message(raw):
    """Header plus a lenient option scan; ordering is judged later."""
    data = bytes(raw)
    if len(data) < 4:
        raise ValueError(ERROR)
    kind = data[0]
    if kind not in MESSAGE_TYPES:
        raise ValueError(ERROR)
    if len(data) > MAX_MESSAGE:
        raise ValueError(ERROR)
    return {"type": kind, "txid": data[1:4], "options": _scan(data[4:])}


def build_message(kind, txid, options):
    """Assemble a datagram from already encoded options."""
    if kind not in MESSAGE_TYPES:
        raise ValueError(ERROR)
    tail = bytes(txid)
    if len(tail) != 3:
        raise ValueError(ERROR)
    body = b"".join(bytes(item) for item in options)
    raw = bytes([kind]) + tail + body
    if len(raw) > MAX_MESSAGE:
        raise ValueError(ERROR)
    return raw


def validate_duid(raw):
    """Return the DUID type of a well formed identity option."""
    data = bytes(raw)
    if len(data) < 2:
        raise ValueError(ERROR)
    kind = int.from_bytes(data[:2], "big")
    if kind not in DUID_MIN:
        raise ValueError(ERROR)
    body = data[2:]
    if len(body) < DUID_MIN[kind]:
        raise ValueError(ERROR)
    if kind == 4 and len(body) != 18:
        raise ValueError(ERROR)
    return kind


def _check_domains(value):
    """Wire encoded domain names, lower cased and strictly ascending."""
    data = bytes(value)
    names = []
    pos = 0
    while pos < len(data):
        labels = []
        while True:
            if pos >= len(data):
                raise ValueError(ERROR)
            size = data[pos]
            pos += 1
            if size == 0:
                break
            if size > 63:
                raise ValueError(ERROR)
            if pos + size > len(data):
                raise ValueError(ERROR)
            labels.append(data[pos : pos + size].lower())
            pos += size
        names.append(b".".join(labels))
    if not names or len(names) > MAX_DOMAINS:
        raise ValueError(ERROR)
    for left, right in zip(names, names[1:]):
        if left >= right:
            raise ValueError(ERROR)
    return tuple(names)


def message_digest(message):
    """Digest over the transaction id and the option stream in wire order."""
    parsed = message if isinstance(message, dict) else parse_message(message)
    blob = bytearray()
    blob.append(parsed["type"])
    blob.extend(bytes(parsed["txid"]))
    for item in parsed["options"]:
        blob.extend(item["code"].to_bytes(2, "big"))
        blob.extend(len(item["value"]).to_bytes(2, "big"))
        blob.extend(item["value"])
    return hashlib.sha256(bytes(blob)).digest()


def _find(options, code):
    for item in options:
        if item["code"] == code:
            return item["value"]
    return None


def guard_message(raw, policy=None):
    """Verdict for one datagram, without the stage trace."""
    result = open_guard_session(raw, policy)
    return {
        "state": result["state"],
        "stage": result["stage"],
        "reason": result["reason"],
        "msg_type": result["msg_type"],
        "digest": result["digest"],
        "accepted": result["state"] == "guarded",
    }


def open_guard_session(raw, policy=None):
    """Every stage in order; a refusal keeps only the stages it reached."""
    stages = list(STAGES)
    result = {
        "state": "rejected",
        "stage": "parse",
        "reason": "",
        "stages": ["parse"],
        "msg_type": None,
        "txid": None,
        "digest": None,
        "domains": (),
    }
    try:
        message = parse_message(raw)
    except ValueError:
        result["reason"] = "malformed"
        return result
    result["msg_type"] = message["type"]
    result["txid"] = message["txid"]

    result["stage"] = "canonical"
    domains = ()
    try:
        options = decode_options(bytes(raw)[4:])
        domain = _find(options, OPTIONS["domain"])
        if domain is not None:
            domains = _check_domains(domain)
    except ValueError:
        result["stages"] = stages[:2]
        result["reason"] = "noncanonical"
        return result

    result["stage"] = "identity"
    client = _find(options, OPTIONS["clientid"])
    if client is None:
        result["stages"] = stages[:3]
        result["reason"] = "missing_clientid"
        return result
    try:
        validate_duid(client)
    except ValueError:
        result["stages"] = stages[:3]
        result["reason"] = "bad_clientid"
        return result
    server = _find(options, OPTIONS["serverid"])
    if server is not None:
        try:
            validate_duid(server)
        except ValueError:
            result["stages"] = stages[:3]
            result["reason"] = "bad_serverid"
            return result
        if client == server:
            result["stages"] = stages[:3]
            result["reason"] = "squatting_identity"
            return result

    result["stage"] = "timers"
    elapsed = _find(options, OPTIONS["elapsed"])
    if elapsed is not None:
        if len(elapsed) != 2:
            result["stages"] = stages[:4]
            result["reason"] = "bad_timer"
            return result
        if int.from_bytes(elapsed, "big") > MAX_ELAPSED:
            result["stages"] = stages[:4]
            result["reason"] = "bad_timer"
            return result
    binding = _find(options, OPTIONS["ia_na"])
    if binding is not None:
        if len(binding) < 12:
            result["stages"] = stages[:4]
            result["reason"] = "bad_timer"
            return result
        first = int.from_bytes(binding[4:8], "big")
        second = int.from_bytes(binding[8:12], "big")
        if first >= second:
            result["stages"] = stages[:4]
            result["reason"] = "bad_timer"
            return result
        try:
            decode_options(binding[12:])
        except ValueError:
            result["stages"] = stages[:4]
            result["reason"] = "bad_timer"
            return result

    result["stage"] = "policy"
    allowed = None
    if isinstance(policy, dict):
        allowed = policy.get("allowed_types")
    if allowed is not None and message["type"] not in tuple(allowed):
        result["stages"] = stages[:5]
        result["reason"] = "type_not_allowed"
        return result
    for key in POLICY_REQUIRED.get(message["type"], ()):
        if _find(options, OPTIONS[key]) is None:
            result["stages"] = stages[:5]
            result["reason"] = "missing_" + key
            return result

    result["state"] = "guarded"
    result["stage"] = "verdict"
    result["stages"] = stages
    result["digest"] = message_digest(message)
    result["domains"] = domains
    return result