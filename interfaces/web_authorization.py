"""Application-level authorization for external web tools.

This is a cooperative in-process policy, not OS-level isolation or
authenticated agent identity. Only trusted orchestration code should issue
contexts; model output and scraped pages must never be used to issue them.
"""

from dataclasses import dataclass, field
from enum import Enum
import os
from threading import RLock
from time import monotonic
from uuid import UUID, uuid4

from interfaces.security_audit import record_decision


class AgentIdentity(Enum):
    RESEARCHER = "researcher"
    ANALYST = "analyst"
    DOCUMENTER = "documenter"
    COORDINATOR = "coordinator"


class WebPermission(Enum):
    SEARCH = "web:search"
    READ = "web:read"


@dataclass(frozen=True)
class WebAuthorization:
    """Immutable, explicit identity label and permissions for a web task."""

    agent: AgentIdentity
    permissions: frozenset[WebPermission]
    request_id: UUID = field(default_factory=uuid4)

    def __post_init__(self):
        if type(self.agent) is not AgentIdentity:
            raise TypeError("Invalid agent identity.")
        if type(self.permissions) is not frozenset or any(
            type(permission) is not WebPermission
            for permission in self.permissions
        ):
            raise TypeError("Invalid web permission set.")
        if type(self.request_id) is not UUID:
            raise TypeError("Invalid request ID.")


class AuditStage(Enum):
    POLICY = "policy"
    RESEARCH_ENTRY = "research_entry"
    SEARCH_TOOL = "search_tool"
    DNS_READER = "dns_reader"
    HTTP_READER = "http_reader"


DEFAULT_WEB_TTL_SECONDS = 300
MAX_WEB_TTL_SECONDS = 900
MAX_ACTIVE_GRANTS = 256
_ALL_WEB_PERMISSIONS = frozenset(WebPermission)


@dataclass(frozen=True)
class _Lease:
    context: WebAuthorization
    expires_at: float


# Process-local, trusted policy state. Grants are never persisted or inherited
# by a new Python process. Identity matching rejects copied/reconstructed data.
_active_grants: dict[UUID, _Lease] = {}
_grant_lock = RLock()


def _reset_grants_after_fork() -> None:
    global _active_grants, _grant_lock
    _active_grants = {}
    _grant_lock = RLock()


if hasattr(os, "register_at_fork"):
    os.register_at_fork(after_in_child=_reset_grants_after_fork)


def grant_research_web(
    allow_web: bool,
    *,
    ttl_seconds: int = DEFAULT_WEB_TTL_SECONDS,
    permissions: frozenset[WebPermission] = _ALL_WEB_PERMISSIONS,
) -> WebAuthorization:
    """Issue a bounded, scoped lease from a trusted explicit approval flag."""
    if type(allow_web) is not bool:
        record_decision(event="grant", agent="researcher", permission="web:grant",
                        stage="grant", decision="denied", reason="invalid_approval")
        raise TypeError("allow_web must be a boolean.")
    if not allow_web:
        record_decision(event="grant", agent="researcher", permission="web:grant",
                        stage="grant", decision="denied", reason="approval_missing")
        raise PermissionError("La investigación web no está autorizada.")
    if (
        type(ttl_seconds) is not int
        or not 1 <= ttl_seconds <= MAX_WEB_TTL_SECONDS
        or type(permissions) is not frozenset
        or not permissions
        or any(type(p) is not WebPermission for p in permissions)
    ):
        record_decision(event="grant", agent="researcher", permission="web:grant",
                        stage="grant", decision="denied", reason="invalid_lease")
        raise ValueError("Invalid web lease duration or scope.")

    context = WebAuthorization(agent=AgentIdentity.RESEARCHER, permissions=permissions)
    with _grant_lock:
        now = monotonic()
        for request_id, lease in list(_active_grants.items()):
            if now >= lease.expires_at:
                del _active_grants[request_id]
        if len(_active_grants) >= MAX_ACTIVE_GRANTS:
            record_decision(event="grant", agent=context.agent.value,
                            permission="web:grant", stage="grant",
                            decision="denied", reason="capacity_limit",
                            request_id=context.request_id)
            raise PermissionError("Límite de autorizaciones activas.")
        record_decision(event="grant", agent=context.agent.value, permission="web:grant",
                        stage="grant", decision="allowed", reason="explicit_approval",
                        request_id=context.request_id, ttl_seconds=ttl_seconds)
        _active_grants[context.request_id] = _Lease(context, monotonic() + ttl_seconds)
    return context


def revoke_web_authorization(authorization: WebAuthorization | None) -> bool:
    """Remove a lease before auditing revocation, even if logging fails."""
    valid = type(authorization) is WebAuthorization
    agent = authorization.agent.value if valid else "unknown"
    request_id = authorization.request_id if valid else None
    with _grant_lock:
        lease = _active_grants.get(request_id)
        revoked = lease is not None and lease.context is authorization
        if revoked:
            del _active_grants[request_id]
        record_decision(
            event="revoke", agent=agent, permission="web:revoke", stage="revoke",
            decision="allowed" if revoked else "denied",
            reason="grant_revoked" if revoked else "inactive_grant",
            request_id=request_id,
        )
        return revoked


def require_web_permission(
    authorization: WebAuthorization | None,
    permission: WebPermission,
    *,
    stage: AuditStage = AuditStage.POLICY,
) -> None:
    """Reject unissued, expired or revoked leases before new web operations."""
    valid_context = type(authorization) is WebAuthorization
    valid_permission = type(permission) is WebPermission
    valid_stage = type(stage) is AuditStage
    agent = authorization.agent.value if valid_context else "unknown"
    request_id = authorization.request_id if valid_context else None

    with _grant_lock:
        if not valid_context:
            reason = "invalid_context"
        elif not valid_permission:
            reason = "invalid_permission"
        elif not valid_stage:
            reason = "invalid_stage"
        elif authorization.agent is not AgentIdentity.RESEARCHER:
            reason = "wrong_agent"
        elif permission not in authorization.permissions:
            reason = "missing_scope"
        else:
            lease = _active_grants.get(request_id)
            if lease is None or lease.context is not authorization:
                reason = "inactive_grant"
            elif monotonic() >= lease.expires_at:
                del _active_grants[request_id]
                reason = "expired_grant"
            else:
                reason = "scope_granted"

        allowed = reason == "scope_granted"
        record_decision(
            event="permission_check", agent=agent,
            permission=permission.value if valid_permission else "unknown",
            stage=stage.value if valid_stage else "unknown",
            decision="allowed" if allowed else "denied",
            reason=reason, request_id=request_id,
        )
        if not allowed:
            raise PermissionError("Operación web no autorizada.")
