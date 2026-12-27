"""Broker for independent confined traceability validation."""
import os
from pathlib import Path
import secrets
import subprocess
import sys

from interfaces.web_authorization import AuditStage, WebPermission, require_web_permission
from tools import evm_ipc as ipc
from tools.isolated_evm import _spawn, WorkerUnavailableError
from tools.research_trace_worker import (
    VERSION, TASK, DOMAIN, MAX_INPUT, MAX_OUTPUT_CHARS, REASONS, parse_report,
)

WORKER = Path(__file__).resolve().with_name("research_trace_worker.py")


class TraceReviewError(RuntimeError):
    """No authenticated traceability verdict was obtained."""


def label_sources(evidence):
    return [{"id": f"S{i}", **record} for i, record in enumerate(evidence, 1)]


def _decode(output, key, body, tag, pid):
    reply, _ = ipc.open_message(key, "response", output, ipc.MAX_RESPONSE_BYTES, domain=DOMAIN)
    expected = {k:v for k,v in body.items() if k not in ("evidence","model_text")}
    expected.update(pid=pid, request_mac=tag)
    if (set(reply) != set(expected) | {"decision"}
            or type(pid) is not int or pid <= 0 or pid == os.getpid()
            or any(type(reply[k]) is not type(v) or reply[k] != v for k,v in expected.items())
            or type(reply["decision"]) is not str or reply["decision"] not in REASONS):
        raise ValueError("Invalid trace decision.")
    return reply["decision"]


def validate_trace(model_text, evidence, *, authorization):
    """Return only a structurally verified report, never raw rejected output."""
    require_web_permission(authorization, WebPermission.READ, stage=AuditStage.RESEARCH_ENTRY)
    if sys.platform != "linux":
        raise TraceReviewError("La validación requiere Linux.")
    if type(model_text) is not str or len(model_text) > MAX_OUTPUT_CHARS:
        return None, "invalid_schema"
    key = secrets.token_bytes(ipc.KEY_BYTES)
    body = {"version": VERSION, "task": TASK, "session": secrets.token_hex(16),
            "parent_pid": os.getpid(), "grant_id": authorization.request_id.hex,
            "agent_id": authorization.credential.instance_id.hex,
            "evidence": evidence, "model_text": model_text}
    try:
        raw, tag = ipc.seal(key, "request", body, domain=DOMAIN)
        if len(raw) > MAX_INPUT:
            raise ValueError("Oversized trace payload.")
        pid, output = _spawn(raw, key, worker=WORKER)
        verdict = _decode(output, key, body, tag, pid)
        parsed = parse_report(model_text) if verdict == "valid" else None
    except (ValueError, TypeError, OverflowError, RecursionError, OSError,
            subprocess.TimeoutExpired, WorkerUnavailableError):
        raise TraceReviewError("No se pudo verificar la trazabilidad.") from None
    require_web_permission(authorization, WebPermission.READ, stage=AuditStage.RESEARCH_ENTRY)
    return parsed, verdict


def format_report(report, evidence):
    """Render the validated data using parent-owned source metadata."""
    if report is None:
        return ("INFORME GENERADO RECHAZADO\n"
                "No superó la comprobación de citas y estructura. "
                "Se conserva exclusivamente la evidencia revisada.")
    if report["status"] == "insufficient":
        return "INFORMACIÓN INSUFICIENTE: el modelo no presentó afirmaciones trazables."
    by_id = {record["id"]: record for record in evidence}
    lines = ["TRAZABILIDAD LITERAL VERIFICADA; VERACIDAD Y RELACIÓN SEMÁNTICA NO CERTIFICADAS."]
    for claim in report["claims"]:
        source = by_id[claim["source_id"]]
        origin = "página leída" if source["read"] else "descripción del buscador, página no leída"
        if claim["kind"] == "quote":
            lines.append(f'\nCITA TEXTUAL [{source["id"]}] ({origin}):\n{claim["quote"]}')
        else:
            label = "INTERPRETACIÓN NO VERIFICADA" if claim["kind"] == "interpretation" else "HIPÓTESIS NO VERIFICADA"
            lines.append(f'\n{label} [{source["id"]}]:\n{claim["text"]}\n'
                         f'Extracto asociado ({origin}): {claim["quote"]}')
    return "\n".join(lines)
