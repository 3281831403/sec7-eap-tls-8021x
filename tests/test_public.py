"""Public smoke tests for EAP-TLS supplicant handling."""

from __future__ import annotations

import pytest

from eaptls import (
    EAP_FAILURE,
    EAP_REQUEST,
    EAP_RESPONSE,
    EAP_SUCCESS,
    FLAG_LENGTH,
    FLAG_MORE,
    TYPE_IDENTITY,
    TYPE_TLS,
    build_identity_response,
    encode_packet,
    fragment_tls,
    handle_packet,
    new_session,
    parse_packet,
    parse_tls_block,
    verify_success,
)


def identity_request(identifier=1):
    return encode_packet(EAP_REQUEST, identifier, bytes([TYPE_IDENTITY]))


def tls_request(identifier, block):
    return encode_packet(EAP_REQUEST, identifier, bytes([TYPE_TLS]) + block)


def test_packet_framing_counts_the_header() -> None:
    raw = encode_packet(EAP_REQUEST, 7, b"\x0d\x20")
    assert raw == b"\x01\x07\x00\x06\x0d\x20"
    parsed = parse_packet(raw)
    assert parsed["code"] == EAP_REQUEST
    assert parsed["identifier"] == 7
    assert parsed["length"] == 6
    assert parsed["data"] == b"\x0d\x20"
    for bad in (raw + b"\x00", raw[:5], b"\x09" + raw[1:], b"", b"\x01\x07\x00"):
        with pytest.raises(ValueError):
            parse_packet(bad)
    with pytest.raises(ValueError):
        encode_packet(9, 1)
    with pytest.raises(ValueError):
        encode_packet(EAP_REQUEST, 256)


def test_tls_fragments_flag_the_chunks() -> None:
    single = fragment_tls(b"hello", 32)
    assert single == [b"\x00hello"]
    payload = bytes(range(64))
    blocks = fragment_tls(payload, 16)
    assert len(blocks) == 5
    assert blocks[0][0] == FLAG_LENGTH | FLAG_MORE
    assert int.from_bytes(blocks[0][1:5], "big") == 64
    assert blocks[1][0] == FLAG_MORE
    assert blocks[-1][0] == 0x00
    assert all(len(block) <= 16 for block in blocks)
    joined = b"".join(parse_tls_block(block)["payload"] for block in blocks)
    assert joined == payload
    with pytest.raises(ValueError):
        fragment_tls(b"", 16)
    with pytest.raises(ValueError):
        fragment_tls(b"x", 5)


def test_tls_reassembly_reaches_the_challenge_phase() -> None:
    payload = bytes(range(40))
    state = new_session("user@example.com")
    for index, block in enumerate(fragment_tls(payload, 16), start=1):
        result = handle_packet(state, tls_request(index, block), 0)
        assert result["outcome"] == "tls"
        assert result["stages"] == ["parse", "type", "fragment"]
        assert result["reason"] == ""
    assert state["phase"] == "challenge"
    assert state["buffer"] == payload
    broken = new_session("user@example.com")
    liar = bytes([FLAG_LENGTH]) + (99).to_bytes(4, "big") + b"abcdef"
    result = handle_packet(broken, tls_request(1, liar), 0)
    assert result["reason"] == "length_mismatch"


def test_success_needs_an_empty_payload_and_a_finished_exchange() -> None:
    early = new_session("user@example.com")
    assert handle_packet(early, encode_packet(EAP_SUCCESS, 9), 0)["reason"] == "unexpected_success"
    state = new_session("user@example.com")
    for index, block in enumerate(fragment_tls(b"tlsdata", 32), start=1):
        handle_packet(state, tls_request(index, block), 0)
    assert state["phase"] == "challenge"
    assert handle_packet(state, encode_packet(EAP_SUCCESS, 9, b"\x01"), 0)["reason"] == "bad_success"
    done = handle_packet(state, encode_packet(EAP_SUCCESS, 10), 0)
    assert done["outcome"] == "established"
    assert state["phase"] == "established"
    assert verify_success(parse_packet(encode_packet(EAP_SUCCESS, 11))) is True
    assert verify_success(parse_packet(encode_packet(EAP_SUCCESS, 11, b"x"))) is False
    failed = handle_packet(state, encode_packet(EAP_FAILURE, 12), 0)
    assert failed["outcome"] == "failed"
    assert state["phase"] == "failed"


def test_identity_retransmission_and_rollback() -> None:
    state = new_session("user@example.edu", outer_identity="anonymous@example.edu")
    first = handle_packet(state, identity_request(3), 0)
    assert first["outcome"] == "identity"
    body = parse_packet(first["response"])
    assert body["code"] == EAP_RESPONSE
    assert body["identifier"] == 3
    assert body["data"] == bytes([TYPE_IDENTITY]) + b"anonymous@example.edu"
    replay = handle_packet(state, identity_request(3), 0)
    assert replay["outcome"] == "retransmit"
    assert replay["response"] == first["response"]
    reused = handle_packet(state, tls_request(3, b"\x20"), 0)
    assert reused["reason"] == "identifier_reuse"
    leaky = new_session("user@example.edu", outer_identity="user@example.edu")
    leaky["phase"] = "established"
    assert handle_packet(leaky, identity_request(4), 0)["reason"] == "identity_leak"
    with pytest.raises(ValueError):
        build_identity_response(leaky, 4)
    stream = new_session("user@example.com")
    handle_packet(stream, tls_request(1, b"\x40abc"), 0)
    assert stream["buffer"] == b"abc"
    malformed = handle_packet(stream, b"\x01\x02\x00", 0)
    assert malformed["reason"] == "malformed"
    assert stream["buffer"] == b"abc"
    assert handle_packet(stream, b"\x02\x09\x00\x04", 0)["reason"] == "unexpected_response"