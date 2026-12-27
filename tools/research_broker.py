"""Trusted research source-selection broker; no network access in child."""
import os
from pathlib import Path
import secrets
import subprocess
import sys

from interfaces.web_authorization import (
    AuditStage, WebPermission, require_web_permission,
)
from tools import evm_ipc as ipc
from tools.isolated_evm import _spawn, WorkerUnavailableError
from tools.research_plan_worker import (
    VERSION, TASK, DOMAIN, MAX_INPUT, MAX_CANDIDATES, MAX_READS, FIELD_LIMITS,
)

WORKER = Path(__file__).resolve().with_name("research_plan_worker.py")


class ResearchWorkerError(RuntimeError):
    """A research selection could not be verified."""


def _normalize(results):
    if type(results) is not list:
        raise ResearchWorkerError("Resultado de búsqueda inválido.")
    candidates = []
    for item in results[:MAX_CANDIDATES]:
        if type(item) is not dict:
            continue
        if any(type(item.get(field)) is not str for field in FIELD_LIMITS):
            continue
        # Never truncate a destination URL; reject it instead.
        if len(item["url"]) > FIELD_LIMITS["url"]:
            continue
        candidates.append({
            "title": item["title"][:FIELD_LIMITS["title"]],
            "url": item["url"],
            "description": item["description"][:FIELD_LIMITS["description"]],
        })
    return candidates


def _decode(output, key, body, tag, worker_pid):
    response, _ = ipc.open_message(key, "response", output, ipc.MAX_RESPONSE_BYTES, domain=DOMAIN)
    expected = {"version": VERSION, "task": TASK, "session": body["session"],
                "parent_pid": os.getpid(), "pid": worker_pid, "request_mac": tag,
                "grant_id": body["grant_id"], "agent_id": body["agent_id"]}
    if (set(response) != set(expected) | {"indices"}
            or any(type(response[k]) is not type(v) or response[k] != v for k,v in expected.items())
            or type(worker_pid) is not int or worker_pid <= 0 or worker_pid == os.getpid()):
        raise ValueError("Invalid research response identity.")
    indices = response["indices"]
    if (type(indices) is not list or len(indices) > len(body["candidates"])
            or any(type(i) is not int or not 0 <= i < len(body["candidates"]) for i in indices)
            or indices != sorted(set(indices))):
        raise ValueError("Invalid candidate indices.")
    return [dict(body["candidates"][i]) for i in indices]


def select_sources(results, *, authorization):
    """Select from a bounded search-result snapshot; never accept child URLs.

    Web authorization stays in the parent and is checked both before and
    after the authenticated, confined selector. Network tools separately
    check the live lease on each operation.
    """
    require_web_permission(authorization, WebPermission.READ, stage=AuditStage.RESEARCH_ENTRY)
    if sys.platform != "linux":
        raise ResearchWorkerError("El trabajador de investigación requiere Linux.")
    candidates = _normalize(results)
    key = secrets.token_bytes(ipc.KEY_BYTES)
    body = {"version": VERSION, "task": TASK, "session": secrets.token_hex(16),
            "parent_pid": os.getpid(), "grant_id": authorization.request_id.hex,
            "agent_id": authorization.credential.instance_id.hex, "candidates": candidates}
    try:
        raw, tag = ipc.seal(key, "request", body, domain=DOMAIN)
        if len(raw) > MAX_INPUT:
            raise ValueError("Oversized request.")
        pid, output = _spawn(raw, key, worker=WORKER)
        selected = _decode(output, key, body, tag, pid)
    except (ValueError, TypeError, OverflowError, RecursionError, OSError,
            subprocess.TimeoutExpired, WorkerUnavailableError):
        raise ResearchWorkerError("No se pudo verificar la selección de fuentes.") from None
    require_web_permission(authorization, WebPermission.READ, stage=AuditStage.RESEARCH_ENTRY)
    return selected
