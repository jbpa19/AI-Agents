"""Authenticated, one-shot EVM IPC messages (no network or persistent key).

The broker and its trusted child share a fresh key via an inherited pipe.
HMAC proves possession of that session key, not independent OS identity.
"""
import hmac
import json

VERSION = 2
TASK = "evm.calculate"
KEY_BYTES = 32
MAX_REQUEST_BYTES = 2048
MAX_RESPONSE_BYTES = 16384
_DOMAIN = b"AI-AGENTS/EVM-IPC/v2\x00"


def _unique_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON key.")
        result[key] = value
    return result


def _reject_constant(value):
    raise ValueError("Invalid JSON constant.")


def valid_hex(value, length):
    return (type(value) is str and len(value) == length
            and all(c in "0123456789abcdef" for c in value))


def _canonical(payload):
    return json.dumps(payload, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True, allow_nan=False).encode("ascii")


def _tag(key, direction, body, domain=_DOMAIN):
    if type(key) is not bytes or len(key) != KEY_BYTES:
        raise ValueError("Invalid IPC key.")
    if direction not in ("request", "response"):
        raise ValueError("Invalid IPC direction.")
    return hmac.digest(key, domain + direction.encode("ascii") + b"\x00"
                       + _canonical(body), "sha256").hex()


def seal(key, direction, body, *, domain=_DOMAIN):
    tag = _tag(key, direction, body, domain)
    return _canonical({"body": body, "mac": tag}), tag


def open_message(key, direction, raw, limit, *, domain=_DOMAIN):
    if type(raw) is not bytes or not 0 < len(raw) <= limit:
        raise ValueError("Invalid IPC message size.")
    envelope = json.loads(raw.decode("ascii"), object_pairs_hook=_unique_pairs,
                          parse_constant=_reject_constant)
    if (type(envelope) is not dict or set(envelope) != {"body", "mac"}
            or type(envelope["body"]) is not dict
            or not valid_hex(envelope["mac"], 64)):
        raise ValueError("Invalid IPC envelope.")
    expected = _tag(key, direction, envelope["body"], domain)
    if not hmac.compare_digest(expected, envelope["mac"]):
        raise ValueError("Invalid IPC authentication.")
    return envelope["body"], envelope["mac"]


def validate_request(body, expected_parent):
    if (set(body) != {"version", "task", "session", "parent_pid", "values"}
            or type(body["version"]) is not int or body["version"] != VERSION
            or body["task"] != TASK or not valid_hex(body["session"], 32)
            or type(body["parent_pid"]) is not int or body["parent_pid"] != expected_parent
            or type(body["values"]) is not list or len(body["values"]) != 4
            or any(type(v) not in (int, float, str, bool, type(None)) for v in body["values"])):
        raise ValueError("Invalid authenticated request.")
    return body["values"]
