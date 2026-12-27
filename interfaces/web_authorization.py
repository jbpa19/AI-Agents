"""Application-level authorization for external web tools.

This is a cooperative in-process policy, not OS-level isolation or
authenticated agent identity. Only trusted orchestration code should issue
contexts; model output and scraped pages must never be used to issue them.
"""

from dataclasses import dataclass, field
from enum import Enum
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


def grant_research_web(allow_web: bool) -> WebAuthorization:
    """Issue the research scopes from a trusted explicit approval flag."""
    if type(allow_web) is not bool:
        record_decision(event="grant", agent="researcher", permission="web:grant",
                        stage="grant", decision="denied", reason="invalid_approval")
        raise TypeError("allow_web must be a boolean.")
    if not allow_web:
        record_decision(event="grant", agent="researcher", permission="web:grant",
                        stage="grant", decision="denied", reason="approval_missing")
        raise PermissionError("La investigación web no está autorizada.")
    context = WebAuthorization(
        agent=AgentIdentity.RESEARCHER,
        permissions=frozenset({WebPermission.SEARCH, WebPermission.READ}),
    )
    record_decision(event="grant", agent=context.agent.value, permission="web:grant",
                    stage="grant", decision="allowed", reason="explicit_approval",
                    request_id=context.request_id)
    return context


def require_web_permission(
    authorization: WebAuthorization | None,
    permission: WebPermission,
    *,
    stage: AuditStage = AuditStage.POLICY,
) -> None:
    """Deny by default; persist the decision before permitting work."""
    valid_context = type(authorization) is WebAuthorization
    valid_permission = type(permission) is WebPermission
    valid_stage = type(stage) is AuditStage
    agent = authorization.agent.value if valid_context else "unknown"
    request_id = authorization.request_id if valid_context else None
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
