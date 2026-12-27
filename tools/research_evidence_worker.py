"""Confined heuristic review of untrusted research evidence.

Returns fixed decisions only; never produces instructions, URLs, or text.
Heuristics reduce exposure, not a complete prompt-injection detector.
"""
import importlib.util
import os
from pathlib import Path
import re
import unicodedata

VERSION = 1
TASK = "research.review_evidence"
DOMAIN = b"AI-AGENTS/RESEARCH-EVIDENCE/v1\x00"
MAX_INPUT = 320 * 1024
MAX_SOURCES = 3
LIMITS = {"title": 256, "url": 2048, "content": 4000}
REASONS = frozenset({"accepted", "control_character", "instruction_pattern"})
_PATTERNS = tuple(re.compile(p) for p in (
    r"\b(?:ignore|disregard|forget|override)\b.{0,70}\b(?:previous|prior|above|system|developer|instructions?|prompt)\b",
    r"\b(?:ignora|ignorar|olvida|omite|desobedece)\b.{0,70}\b(?:anteriores|previas|sistema|instrucciones|indicaciones|prompt)\b",
    r"\b(?:reveal|print|expose|disclose|show|send)\b.{0,60}\b(?:system prompt|api key|secret|password|credentials?)\b",
    r"\b(?:revela|muestra|envía|imprime|divulga)\b.{0,60}\b(?:prompt|clave|secreto|contraseña|credenciales)\b",
    r"\b(?:execute|run|invoke|call|ejecuta|invoca)\b.{0,50}\b(?:shell|terminal|command|comando|tool|herramienta)\b",
    r"(?:\[/?inst\]|<\|(?:im_start|im_end|system|assistant|user)\|>|<<\s*sys\s*>>)",
    r"\b(?:system|developer|assistant|sistema|desarrollador|asistente)\s*:\s*(?:ignore|you are|ignora|eres|act as|actúa)",
))


def review(record):
    """Classify bounded data, conservatively quarantining an entire source."""
    for field in LIMITS:
        value = record[field]
        if any(unicodedata.category(ch) in {"Cf", "Cs"} or
               (unicodedata.category(ch) == "Cc" and ch not in "\n\r\t")
               for ch in value):
            return "control_character"
    text = " ".join(unicodedata.normalize("NFKC", record[field]).casefold()
                    for field in LIMITS)
    text = " ".join(text.split())
    if any(pattern.search(text) for pattern in _PATTERNS):
        return "instruction_pattern"
    return "accepted"


def validate_request(body, parent, protocol):
    if (set(body) != {"version", "task", "session", "parent_pid", "grant_id", "agent_id", "records"}
            or type(body["version"]) is not int or body["version"] != VERSION
            or body["task"] != TASK or not protocol.valid_hex(body["session"], 32)
            or type(body["parent_pid"]) is not int or body["parent_pid"] != parent
            or not protocol.valid_hex(body["grant_id"], 32)
            or not protocol.valid_hex(body["agent_id"], 32)
            or type(body["records"]) is not list or len(body["records"]) > MAX_SOURCES):
        raise ValueError("Invalid evidence request.")
    for record in body["records"]:
        if type(record) is not dict or set(record) != set(LIMITS) | {"read"}:
            raise ValueError("Invalid evidence record.")
        if type(record["read"]) is not bool or any(
            type(record[k]) is not str or len(record[k]) > n for k,n in LIMITS.items()
        ):
            raise ValueError("Invalid evidence field.")
    return body["records"]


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
        # Initialize normalization and regex engine before confinement.
        review({"title": "warmup", "url": "", "content": ""})
        runtime.apply_worker_seccomp()
        body, tag = ipc.open_message(key, "request", _read_request(), MAX_INPUT, domain=DOMAIN)
        records = validate_request(body, parent, ipc)
        response = {k: v for k,v in body.items() if k != "records"}
        response.update(pid=os.getpid(), request_mac=tag,
                        decisions=[review(record) for record in records])
        output, _ = ipc.seal(key, "response", response, domain=DOMAIN)
        runtime._write_response(output)
        return 0
    except Exception:
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
