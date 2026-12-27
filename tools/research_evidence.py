"""Parent-side authentication and data-only evidence preparation."""
import os
from pathlib import Path
import secrets
import subprocess
import sys

from interfaces.web_authorization import AuditStage, WebPermission, require_web_permission
from tools import evm_ipc as ipc
from tools.isolated_evm import _spawn, WorkerUnavailableError
from tools.research_evidence_worker import VERSION, TASK, DOMAIN, MAX_INPUT, MAX_SOURCES, LIMITS, REASONS

WORKER = Path(__file__).resolve().with_name("research_evidence_worker.py")


class EvidenceReviewError(RuntimeError):
    """Evidence could not be reviewed safely."""


def _snapshot(records):
    if type(records) is not list or len(records) > MAX_SOURCES:
        raise EvidenceReviewError("Cantidad de fuentes inválida.")
    result = []
    for item in records:
        if (type(item) is not dict or set(item) != set(LIMITS) | {"read"}
                or type(item["read"]) is not bool
                or any(type(item[k]) is not str for k in LIMITS)
                or len(item["url"]) > LIMITS["url"]):
            raise EvidenceReviewError("Formato de evidencia inválido.")
        result.append({"title": item["title"][:LIMITS["title"]], "url": item["url"],
                       "content": item["content"][:LIMITS["content"]], "read": item["read"]})
    return result


def _decode(output, key, body, tag, pid):
    reply, _ = ipc.open_message(key, "response", output, ipc.MAX_RESPONSE_BYTES, domain=DOMAIN)
    expected = {k: v for k,v in body.items() if k != "records"}
    expected.update(pid=pid, request_mac=tag)
    if (set(reply) != set(expected) | {"decisions"}
            or type(pid) is not int or pid <= 0 or pid == os.getpid()
            or any(type(reply[k]) is not type(v) or reply[k] != v for k,v in expected.items())):
        raise ValueError("Invalid review identity.")
    decisions = reply["decisions"]
    if (type(decisions) is not list or len(decisions) != len(body["records"])
            or any(type(reason) is not str or reason not in REASONS for reason in decisions)):
        raise ValueError("Invalid review decisions.")
    # Child may classify, but cannot replace any text or URL.
    return ([dict(record) for record, reason in zip(body["records"], decisions) if reason == "accepted"],
            sum(reason != "accepted" for reason in decisions))


def review_evidence(records, *, authorization):
    require_web_permission(authorization, WebPermission.READ, stage=AuditStage.RESEARCH_ENTRY)
    if sys.platform != "linux":
        raise EvidenceReviewError("La revisión requiere Linux.")
    key = secrets.token_bytes(ipc.KEY_BYTES)
    body = {"version": VERSION, "task": TASK, "session": secrets.token_hex(16),
            "parent_pid": os.getpid(), "grant_id": authorization.request_id.hex,
            "agent_id": authorization.credential.instance_id.hex, "records": _snapshot(records)}
    try:
        raw, tag = ipc.seal(key, "request", body, domain=DOMAIN)
        if len(raw) > MAX_INPUT:
            raise ValueError("Oversized evidence.")
        pid, output = _spawn(raw, key, worker=WORKER)
        accepted, quarantined = _decode(output, key, body, tag, pid)
    except (ValueError, TypeError, OverflowError, RecursionError, OSError,
            subprocess.TimeoutExpired, WorkerUnavailableError):
        raise EvidenceReviewError("No se pudo verificar la revisión de evidencia.") from None
    require_web_permission(authorization, WebPermission.READ, stage=AuditStage.RESEARCH_ENTRY)
    return accepted, quarantined
