"""Application-level authorization for external web tools.

This is a cooperative in-process policy with ephemeral agent attestations,
not independent OS-level isolation or workload authentication. Only trusted orchestration code should issue
contexts; model output and scraped pages must never be used to issue them.
"""

from dataclasses import dataclass, field
from enum import Enum
import os
from threading import RLock
from time import monotonic
from uuid import UUID, uuid4

from interfaces.security_audit import record_decision
from interfaces.agent_identity import (
    AgentIdentity, AgentCredential, claim_agent_identity,
    verify_agent_identity, retire_agent_identity,
)


class WebPermission(Enum):
    SEARCH = "web:search"
    READ = "web:read"


@dataclass(frozen=True)
class WebAuthorization:
    """Immutable, explicit identity label and permissions for a web task."""

    agent: AgentIdentity
    permissions: frozenset[WebPermission]
    request_id: UUID = field(default_factory=uuid4)
    credential: AgentCredential | None = field(default=None, repr=False)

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
    identity: AgentCredential | None = None,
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

    verified = verify_agent_identity(identity)
    if not verified or identity.role is not AgentIdentity.RESEARCHER:
        record_decision(event="grant", agent=identity.role.value if verified else "unknown",
                        permission="web:grant", stage="grant", decision="denied",
                        reason="wrong_agent" if verified else "identity_unverified",
                        identity_verified=verified,
                        agent_instance_id=identity.instance_id if verified else None)
        raise PermissionError("Identidad del agente no autorizada.")
    context = WebAuthorization(agent=identity.role, permissions=permissions, credential=identity)
    with _grant_lock:
        now = monotonic()
        for request_id, lease in list(_active_grants.items()):
            if now >= lease.expires_at:
                del _active_grants[request_id]
                retire_agent_identity(lease.context.credential)
        if len(_active_grants) >= MAX_ACTIVE_GRANTS:
            record_decision(event="grant", agent=context.agent.value,
                            permission="web:grant", stage="grant",
                            decision="denied", reason="capacity_limit",
                            request_id=context.request_id, identity_verified=True,
                            agent_instance_id=identity.instance_id)
            raise PermissionError("Límite de autorizaciones activas.")
        if not claim_agent_identity(identity):
            verified = verify_agent_identity(identity)
            record_decision(event="grant", agent=identity.role.value,
                            permission="web:grant", stage="grant", decision="denied",
                            reason="identity_already_claimed" if verified else "identity_unverified",
                            request_id=context.request_id, identity_verified=verified,
                            agent_instance_id=identity.instance_id if verified else None)
            raise PermissionError("Identidad no disponible para una nueva tarea.")
        try:
            record_decision(event="grant", agent=context.agent.value, permission="web:grant",
                            stage="grant", decision="allowed", reason="explicit_approval",
                            request_id=context.request_id, ttl_seconds=ttl_seconds,
                            identity_verified=True, agent_instance_id=identity.instance_id)
            _active_grants[context.request_id] = _Lease(context, monotonic() + ttl_seconds)
        except BaseException:
            retire_agent_identity(identity)
            raise
    return context


def revoke_web_authorization(authorization: WebAuthorization | None) -> bool:
    """Remove a lease before auditing revocation, even if logging fails."""
    valid = type(authorization) is WebAuthorization
    agent = authorization.agent.value if valid else "unknown"
    request_id = authorization.request_id if valid else None
    with _grant_lock:
        lease = _active_grants.get(request_id)
        revoked = lease is not None and lease.context is authorization
        verified = revoked and verify_agent_identity(authorization.credential)
        if revoked:
            del _active_grants[request_id]
            retire_agent_identity(authorization.credential)
        record_decision(
            event="revoke", agent=agent, permission="web:revoke", stage="revoke",
            decision="allowed" if revoked else "denied",
            reason="grant_revoked" if revoked else "inactive_grant",
            request_id=request_id, identity_verified=verified,
            agent_instance_id=authorization.credential.instance_id if verified else None,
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
        verified = False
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
                retire_agent_identity(authorization.credential)
                reason = "expired_grant"
            elif not verify_agent_identity(authorization.credential) or authorization.credential.role is not authorization.agent:
                del _active_grants[request_id]
                retire_agent_identity(authorization.credential)
                reason = "identity_unverified"
            else:
                verified = True
                reason = "scope_granted"

        allowed = reason == "scope_granted"
        record_decision(
            event="permission_check", agent=agent,
            permission=permission.value if valid_permission else "unknown",
            stage=stage.value if valid_stage else "unknown",
            decision="allowed" if allowed else "denied",
            reason=reason, request_id=request_id, identity_verified=verified,
            agent_instance_id=authorization.credential.instance_id if verified else None,
        )
        if not allowed:
            raise PermissionError("Operación web no autorizada.")
