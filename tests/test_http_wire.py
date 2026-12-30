"""Unit tests for lossless HTTP wire normalization and reconstruction."""

import base64

from wafi_datasets.core.http_wire import (
    normalize_http_bytes,
    record_to_raw_http,
    strip_anon_tokens,
)


def test_normalize_repairs_cl_host_and_roundtrips():
    raw = b"POST /api/login HTTP/1.1\nContent-Length: 999\n\nuser=admin&pass=1' OR 1=1--"
    parsed, err = normalize_http_bytes(raw)
    assert err is None and parsed is not None
    assert "add_host" in parsed["clean_notes"]
    assert "recalc_cl" in parsed["clean_notes"]
    assert parsed["body_len"] == len(b"user=admin&pass=1' OR 1=1--")
    reconstructed = record_to_raw_http(parsed)
    assert b"Host: target.example.com\r\n" in reconstructed
    assert b"Content-Length: 27\r\n" in reconstructed
    assert reconstructed.endswith(b"user=admin&pass=1' OR 1=1--")


def test_preserves_binary_body_losslessly():
    payload = b"\xac\xed\x00\x05sr\x00\x04test"
    raw = b"POST /rpc HTTP/1.1\r\nHost: a.example\r\n\r\n" + payload
    parsed, err = normalize_http_bytes(raw)
    assert err is None and parsed is not None
    assert parsed["body"] == ""
    assert parsed["body_b64"] == base64.b64encode(payload).decode("ascii")
    assert record_to_raw_http(parsed).endswith(payload)


def test_multi_cl_smuggling_is_preserved():
    raw = (
        b"POST / HTTP/1.1\r\nHost: a.example\r\nContent-Length: 5\r\n"
        b"Content-Length: 10\r\n\r\nhello"
    )
    parsed, err = normalize_http_bytes(raw)
    assert err is None and parsed is not None
    assert "recalc_cl" not in parsed["clean_notes"]
    cl_vals = [v for k, v in parsed["headers"] if k.lower() == "content-length"]
    assert cl_vals == ["5", "10"]


def test_anon_hash_detection_and_stripping():
    raw = b"GET /users/u_a1b2c3d4e5f6 HTTP/1.1\r\nHost: a.example\r\nCookie: sid=c_0123456789ab\r\n\r\n"
    parsed, err = normalize_http_bytes(raw)
    assert err is None and parsed is not None
    assert parsed["has_anon_hash"] is True
    assert strip_anon_tokens("/users/u_a1b2c3d4e5f6") == "/users/<ANON>"
