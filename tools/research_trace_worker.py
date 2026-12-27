"""Confined structural and literal-evidence verification (not fact checking)."""
import importlib.util
import json
import os
from pathlib import Path
import re
import unicodedata

VERSION = 1
TASK = "research.verify_trace"
DOMAIN = b"AI-AGENTS/RESEARCH-TRACE/v1\x00"
MAX_INPUT = 384 * 1024
MAX_OUTPUT_CHARS = 16000
MAX_CLAIMS = 6
MAX_QUOTE_CHARS = 500
MAX_TEXT_CHARS = 800
KINDS = frozenset({"quote", "interpretation", "hypothesis"})
REASONS = frozenset({"valid", "invalid_schema", "unknown_source", "quote_not_found",
                     "quote_changed", "invalid_text", "duplicate_claim"})
_URL = re.compile(r"https?://|www\.", re.IGNORECASE)


def _unique(pairs):
    data = {}
    for k, v in pairs:
        if k in data:
            raise ValueError("Duplicate JSON key.")
        data[k] = v
    return data


def _bad_constant(value):
    raise ValueError("Invalid JSON constant.")


def parse_report(raw):
    return json.loads(raw, object_pairs_hook=_unique, parse_constant=_bad_constant)


def _clean_text(text, maximum):
    return (type(text) is str and 0 < len(text) <= maximum and bool(text.strip())
            and not any(unicodedata.category(ch) in {"Cf", "Cs"} or
                        (unicodedata.category(ch) == "Cc" and ch not in "\n\r\t")
                        for ch in text))


def verify_report(raw, evidence):
    """Exact quote membership and shape. Semantic entailment is NOT tested."""
    if type(raw) is not str or len(raw) > MAX_OUTPUT_CHARS:
        return "invalid_schema"
    try:
        report = parse_report(raw)
    except (ValueError, RecursionError, TypeError):
        return "invalid_schema"
    if (type(report) is not dict or set(report) != {"status", "claims"}
            or type(report["status"]) is not str
            or report["status"] not in ("ok", "insufficient")
            or type(report["claims"]) is not list or len(report["claims"]) > MAX_CLAIMS):
        return "invalid_schema"
    if report["status"] == "insufficient":
        return "valid" if not report["claims"] else "invalid_schema"
    if not report["claims"]:
        return "invalid_schema"
    by_id = {item["id"]: item for item in evidence}
    seen = set()
    for item in report["claims"]:
        if (type(item) is not dict or set(item) != {"kind", "source_id", "quote", "text"}
                or type(item["kind"]) is not str or item["kind"] not in KINDS
                or type(item["source_id"]) is not str):
            return "invalid_schema"
        source = by_id.get(item["source_id"])
        if source is None:
            return "unknown_source"
        quote, text = item["quote"], item["text"]
        if not _clean_text(quote, MAX_QUOTE_CHARS) or len(quote.strip()) < 8 or not _clean_text(text, MAX_TEXT_CHARS):
            return "invalid_text"
        if quote not in source["content"]:
            return "quote_not_found"
        if item["kind"] == "quote" and text != quote:
            return "quote_changed"
        if item["kind"] != "quote" and _URL.search(text):
            return "invalid_text"
        identity = (item["kind"], item["source_id"], quote, text)
        if identity in seen:
            return "duplicate_claim"
        seen.add(identity)
    return "valid"


def validate_request(body, parent, ipc):
    if (set(body) != {"version","task","session","parent_pid","grant_id","agent_id","evidence","model_text"}
            or type(body["version"]) is not int or body["version"] != VERSION
            or body["task"] != TASK or not ipc.valid_hex(body["session"], 32)
            or type(body["parent_pid"]) is not int or body["parent_pid"] != parent
            or not ipc.valid_hex(body["grant_id"], 32) or not ipc.valid_hex(body["agent_id"], 32)
            or type(body["model_text"]) is not str or len(body["model_text"]) > MAX_OUTPUT_CHARS
            or type(body["evidence"]) is not list or not 1 <= len(body["evidence"]) <= 3):
        raise ValueError("Invalid trace request.")
    for i, source in enumerate(body["evidence"], 1):
        if (type(source) is not dict or set(source) != {"id","title","url","content","read"}
                or source["id"] != f"S{i}" or type(source["read"]) is not bool
                or any(type(source[k]) is not str or len(source[k]) > n
                       for k,n in (("title",256),("url",2048),("content",4000)))):
            raise ValueError("Invalid source snapshot.")


def _load_runtime():
    spec = importlib.util.spec_from_file_location(
        "_worker_runtime", Path(__file__).resolve().with_name("evm_worker.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _read_request():
    data = bytearray()
    while len(data) <= MAX_INPUT:
        chunk = os.read(0, MAX_INPUT + 1 - len(data))
        if not chunk:
            break
        data.extend(chunk)
    return bytes(data)


def main():
    try:
        runtime = _load_runtime()
        runtime.apply_worker_limits()
        ipc = runtime._load_protocol()
        key = runtime._read_key()
        parent = os.getppid()
        ipc.seal(key, "request", {"warmup": True}, domain=DOMAIN)
        verify_report('{"status":"insufficient","claims":[]}', [])
        runtime.apply_worker_seccomp()
        body, tag = ipc.open_message(key, "request", _read_request(), MAX_INPUT, domain=DOMAIN)
        validate_request(body, parent, ipc)
        decision = verify_report(body["model_text"], body["evidence"])
        response = {k:v for k,v in body.items() if k not in ("evidence","model_text")}
        response.update(pid=os.getpid(), request_mac=tag, decision=decision)
        raw, _ = ipc.seal(key, "response", response, domain=DOMAIN)
        runtime._write_response(raw)
        return 0
    except Exception:
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
