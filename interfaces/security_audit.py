"""Minimal local JSONL decision audit for the Linux prototype.

Records policy metadata only, never queries, URLs, credentials, model content,
or exception details. This is not a tamper-evident or OS-wide audit trail.
"""

from datetime import datetime, timezone
import json
import os
from pathlib import Path
import stat
from uuid import UUID


AUDIT_DIR = Path(__file__).resolve().parents[1] / "logs"
AUDIT_FILENAME = "security_audit.jsonl"

_ALLOWED = {
    "event": frozenset({"grant", "permission_check", "revoke"}),
    "agent": frozenset({"researcher", "analyst", "documenter", "coordinator", "unknown"}),
    "permission": frozenset({"web:grant", "web:revoke", "web:search", "web:read", "unknown"}),
    "stage": frozenset({"grant", "revoke", "policy", "research_entry", "search_tool", "dns_reader", "http_reader", "unknown"}),
    "decision": frozenset({"allowed", "denied"}),
    "reason": frozenset({"explicit_approval", "approval_missing", "invalid_approval",
                         "scope_granted", "invalid_context", "invalid_permission",
                         "invalid_stage", "wrong_agent", "missing_scope",
                         "invalid_lease", "inactive_grant", "expired_grant",
                         "grant_revoked", "capacity_limit", "identity_unverified", "identity_already_claimed"}),
}


class AuditUnavailableError(PermissionError):
    """Authorization cannot proceed if its audit record cannot be stored."""


def record_decision(*, event: str, agent: str, permission: str,
                    stage: str, decision: str, reason: str,
                    request_id: UUID | None = None,
                    ttl_seconds: int | None = None,
                    identity_verified: bool | None = None,
                    agent_instance_id: UUID | None = None) -> None:
    """Append one validated record to a private, local regular file."""
    fields = dict(event=event, agent=agent, permission=permission,
                  stage=stage, decision=decision, reason=reason)
    if any(type(value) is not str or value not in _ALLOWED[key]
           for key, value in fields.items()):
        raise ValueError("Invalid audit metadata.")
    if request_id is not None and type(request_id) is not UUID:
        raise ValueError("Invalid audit request ID.")
    if ttl_seconds is not None and (
        type(ttl_seconds) is not int or not 1 <= ttl_seconds <= 900
        or event != "grant" or decision != "allowed"
    ):
        raise ValueError("Invalid audit lease duration.")
    if identity_verified is not None and type(identity_verified) is not bool:
        raise ValueError("Invalid identity verification flag.")
    if agent_instance_id is not None and (
        type(agent_instance_id) is not UUID or identity_verified is not True
    ):
        raise ValueError("Invalid verified identity metadata.")

    record = {
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "request_id": str(request_id) if request_id is not None else None,
        **fields,
    }
    if ttl_seconds is not None:
        record["ttl_seconds"] = ttl_seconds
    if identity_verified is not None:
        record["identity_verified"] = identity_verified
    if agent_instance_id is not None:
        record["agent_instance_id"] = str(agent_instance_id)
    data = (json.dumps(record, separators=(",", ":")) + "\n").encode("utf-8")

    directory_fd = None
    file_fd = None
    try:
        AUDIT_DIR.mkdir(mode=0o700, exist_ok=True)
        directory_fd = os.open(
            AUDIT_DIR, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
        )
        directory_info = os.fstat(directory_fd)
        if directory_info.st_uid != os.geteuid() or directory_info.st_mode & 0o022:
            raise OSError("Unsafe audit directory.")

        file_fd = os.open(
            AUDIT_FILENAME,
            os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW | os.O_NONBLOCK,
            0o600,
            dir_fd=directory_fd,
        )
        info = os.fstat(file_fd)
        if (not stat.S_ISREG(info.st_mode)
                or info.st_uid != os.geteuid()
                or info.st_nlink != 1
                or info.st_mode & 0o077):
            raise OSError("Unsafe audit file.")
        if os.write(file_fd, data) != len(data):
            raise OSError("Incomplete audit record.")
        os.fsync(file_fd)
    except OSError:
        # No path, exception detail or user input is disclosed.
        raise AuditUnavailableError("Registro de auditoría no disponible.") from None
    finally:
        if file_fd is not None:
            os.close(file_fd)
        if directory_fd is not None:
            os.close(directory_fd)
