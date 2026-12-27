"""Confined deterministic source selector. No web or model client imported."""
import importlib.util
import os
from pathlib import Path

VERSION = 1
TASK = "research.select_sources"
DOMAIN = b"AI-AGENTS/RESEARCH-PLAN/v1\x00"
MAX_INPUT = 128 * 1024
MAX_CANDIDATES = 5
MAX_READS = 3
FIELD_LIMITS = {"title": 256, "url": 2048, "description": 1024}


def _load_runtime():
    spec = importlib.util.spec_from_file_location(
        "_worker_runtime", Path(__file__).resolve().with_name("evm_worker.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def validate_request(body, parent_pid, protocol):
    if (set(body) != {"version", "task", "session", "parent_pid", "grant_id", "agent_id", "candidates"}
            or type(body["version"]) is not int or body["version"] != VERSION
            or body["task"] != TASK or not protocol.valid_hex(body["session"], 32)
            or type(body["parent_pid"]) is not int or body["parent_pid"] != parent_pid
            or not protocol.valid_hex(body["grant_id"], 32)
            or not protocol.valid_hex(body["agent_id"], 32)
            or type(body["candidates"]) is not list or len(body["candidates"]) > MAX_CANDIDATES):
        raise ValueError("Invalid research plan request.")
    for item in body["candidates"]:
        if type(item) is not dict or set(item) != set(FIELD_LIMITS):
            raise ValueError("Invalid candidate.")
        if any(type(item[k]) is not str or len(item[k]) > limit
               for k, limit in FIELD_LIMITS.items()):
            raise ValueError("Invalid candidate field.")
    return body["candidates"]


def select_indices(candidates):
    return [
        index for index, item in enumerate(candidates)
        if item["title"].strip() and item["url"].startswith(("http://", "https://"))
        and item["description"].strip()
        and "error de búsqueda" not in item["title"].lower()
        and "no results found" not in item["description"].lower()
    ]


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
        protocol = runtime._load_protocol()
        key = runtime._read_key()
        parent = os.getppid()
        protocol.seal(key, "request", {"warmup": True}, domain=DOMAIN)
        runtime.apply_worker_seccomp()
        body, tag = protocol.open_message(key, "request", _read_request(),
                                          MAX_INPUT, domain=DOMAIN)
        candidates = validate_request(body, parent, protocol)
        indices = select_indices(candidates)
        response = {"version": VERSION, "task": TASK, "session": body["session"],
                    "parent_pid": parent, "pid": os.getpid(), "request_mac": tag,
                    "grant_id": body["grant_id"], "agent_id": body["agent_id"],
                    "indices": indices}
        output, _ = protocol.seal(key, "response", response, domain=DOMAIN)
        runtime._write_response(output)
        return 0
    except Exception:
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
