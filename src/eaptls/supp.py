"""EAP-TLS over IEEE 802.1X supplicant bookkeeping.

An EAP packet is a code, an identifier and a two byte length that counts the
four header bytes.  EAP-TLS type data starts with one flag byte: the length bit
adds a four byte total, the more bit marks non final fragments and the start
bit opens a new TLS message.  The session moves from identity to challenge and
only then to established, and a retransmitted request must replay the cached
response instead of advancing the state again.
"""

from __future__ import annotations

EAP_REQUEST = 1
EAP_RESPONSE = 2
EAP_SUCCESS = 3
EAP_FAILURE = 4
TYPE_IDENTITY = 1
TYPE_TLS = 13
FLAG_LENGTH = 0x80
FLAG_MORE = 0x40
FLAG_START = 0x20
RESERVED_FLAGS = 0x1F
MAX_FRAGMENT = 1024
ANON_PREFIX = "anonymous@"
_ERROR = "invalid eap packet"


def encode_packet(code, identifier, data=b""):
    """Frame one EAP packet with a length that counts its own header."""
    number = int(code)
    if number not in (EAP_REQUEST, EAP_RESPONSE, EAP_SUCCESS, EAP_FAILURE):
        raise ValueError(_ERROR)
    ident = int(identifier)
    if not 0 <= ident <= 255:
        raise ValueError(_ERROR)
    payload = bytes(data)
    if 4 + len(payload) > 0xFFFF:
        raise ValueError(_ERROR)
    return bytes([number, ident]) + (4 + len(payload) - 1).to_bytes(2, "big") + payload


def parse_packet(raw):
    """Parse an EAP packet; the declared length must match the bytes."""
    data = bytes(raw)
    if len(data) < 4:
        raise ValueError(_ERROR)
    code = data[0]
    if code not in (EAP_REQUEST, EAP_RESPONSE, EAP_SUCCESS, EAP_FAILURE):
        raise ValueError(_ERROR)
    length = int.from_bytes(data[2:4], "big")
    if length < 3:
        raise ValueError(_ERROR)
    if length > len(data):
        raise ValueError(_ERROR)
    return {"code": code, "identifier": data[1], "length": length, "data": data[4:]}


def fragment_tls(payload, mtu=MAX_FRAGMENT):
    """Split a TLS message into EAP-TLS blocks that fit the mtu."""
    data = bytes(payload)
    if not data:
        raise ValueError(_ERROR)
    size = int(mtu)
    if size < 6 or size > MAX_FRAGMENT:
        raise ValueError(_ERROR)
    if len(data) <= size - 1:
        return [bytes([0x00]) + data]
    first_capacity = size - 5
    rest_capacity = size - 1
    blocks = []
    head = data[:first_capacity]
    blocks.append(
        bytes([FLAG_LENGTH])
        + len(data).to_bytes(4, "big")
        + head
    )
    position = first_capacity
    while position < len(data):
        chunk = data[position : position + rest_capacity]
        position += rest_capacity
        flags = FLAG_MORE if position < len(data) else 0x00
        blocks.append(bytes([flags]) + chunk)
    return blocks


def parse_tls_block(block):
    """Split one EAP-TLS block into flags and payload."""
    data = bytes(block)
    if not data:
        raise ValueError(_ERROR)
    flags = data[0]
    if flags & RESERVED_FLAGS:
        raise ValueError(_ERROR)
    position = 1
    total = None
    if flags & FLAG_LENGTH:
        if len(data) < 5:
            raise ValueError(_ERROR)
        total = int.from_bytes(data[1:5], "big")
        position = 5
    payload = data[position:]
    if not payload:
        raise ValueError(_ERROR)
    return {
        "flags": flags,
        "start": bool(flags & FLAG_START),
        "more": bool(flags & FLAG_MORE),
        "total": total,
        "payload": payload,
    }


def new_session(identity, outer_identity=None):
    """Open a supplicant session with an inner and an outer name."""
    if not isinstance(identity, str) or not identity:
        raise ValueError(_ERROR)
    outer = identity if outer_identity is None else outer_identity
    if not isinstance(outer, str) or not outer:
        raise ValueError(_ERROR)
    return {
        "identity": identity,
        "outer_identity": outer,
        "phase": "start",
        "buffer": b"",
        "expected": None,
        "tls_complete": False,
        "last": None,
    }


def build_identity_response(state, identifier=0):
    """Answer an identity request with the outer name, never the inner one."""
    return encode_packet(
        EAP_RESPONSE,
        identifier,
        bytes([TYPE_IDENTITY]) + state["outer_identity"].encode("ascii"),
    )


def verify_success(packet):
    """EAP-Success carries no payload at all."""
    return packet["code"] == EAP_SUCCESS


def handle_packet(state, raw, now=0):
    """Parse, classify, reassemble and transition on one server packet."""
    stages = []
    result = {
        "stages": stages,
        "phase": state["phase"],
        "outcome": "rejected",
        "reason": "",
        "response": None,
    }
    stages.append("parse")
    try:
        packet = parse_packet(raw)
    except (ValueError, TypeError):
        state["buffer"] = b""
        state["expected"] = None
        result["reason"] = "malformed"
        return result
    stages.append("type")
    cache = state["last"]
    if cache is not None and packet["identifier"] == cache["identifier"]:
        if cache["request"]:
            result["outcome"] = "retransmit"
            result["response"] = cache["response"]
            return result
        result["reason"] = "identifier_reuse"
        return result
    if packet["code"] in (EAP_SUCCESS, EAP_FAILURE):
        stages.append("transition")
        if packet["code"] == EAP_FAILURE:
            if packet["data"]:
                result["reason"] = "failure_with_data"
                return result
            state["phase"] = "failed"
            result["phase"] = "failed"
            result["outcome"] = "failed"
            return result
        if not verify_success(packet):
            result["reason"] = "bad_success"
            return result
        state["phase"] = "established"
        result["phase"] = "established"
        result["outcome"] = "established"
        return result
    if not packet["data"]:
        result["reason"] = "empty_request"
        return result
    method = packet["data"][0]
    if method == TYPE_IDENTITY:
        stages.append("identity")
        try:
            response = build_identity_response(state, packet["identifier"])
        except ValueError:
            result["reason"] = "identity_leak"
            return result
        state["phase"] = "identity"
        state["last"] = {
            "identifier": packet["identifier"],
            "request": bytes(raw),
            "response": response,
        }
        result["phase"] = "identity"
        result["outcome"] = "identity"
        result["response"] = response
        return result
    if method != TYPE_TLS:
        result["reason"] = "unsupported_method"
        return result
    stages.append("fragment")
    try:
        block = parse_tls_block(packet["data"][1:])
    except (ValueError, TypeError):
        result["reason"] = "bad_fragment"
        return result
    if block["start"]:
        state["buffer"] = b""
        state["expected"] = None
    if block["total"] is not None:
        if state["buffer"]:
            result["reason"] = "duplicate_length"
            return result
        if state["expected"] is None:
            state["expected"] = block["total"]
        elif state["expected"] != block["total"]:
            result["reason"] = "length_mismatch"
            return result
    state["buffer"] += block["payload"]
    if not block["more"]:
        state["phase"] = "challenge"
        state["tls_complete"] = True
        response = encode_packet(
            EAP_RESPONSE, packet["identifier"], bytes([TYPE_TLS, 0x00])
        )
    else:
        response = encode_packet(
            EAP_RESPONSE, packet["identifier"], bytes([TYPE_TLS, FLAG_MORE])
        )
    state["last"] = {
        "identifier": packet["identifier"],
        "request": bytes(raw),
        "response": response,
    }
    result["phase"] = state["phase"]
    result["outcome"] = "tls"
    result["response"] = response
    return result