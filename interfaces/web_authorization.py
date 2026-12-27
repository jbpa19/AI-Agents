"""Application-level authorization for external web tools.

This is a cooperative in-process policy, not OS-level isolation or
authenticated agent identity. Only trusted orchestration code should issue
contexts; model output and scraped pages must never be used to issue them.
"""

from dataclasses import dataclass
from enum import Enum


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

    def __post_init__(self):
        if type(self.agent) is not AgentIdentity:
            raise TypeError("Invalid agent identity.")
        if type(self.permissions) is not frozenset or any(
            type(permission) is not WebPermission
            for permission in self.permissions
        ):
            raise TypeError("Invalid web permission set.")


def grant_research_web(allow_web: bool) -> WebAuthorization:
    """Issue the research scopes from a trusted explicit approval flag."""
    if type(allow_web) is not bool:
        raise TypeError("allow_web must be a boolean.")
    if not allow_web:
        raise PermissionError("La investigación web no está autorizada.")
    return WebAuthorization(
        agent=AgentIdentity.RESEARCHER,
        permissions=frozenset({WebPermission.SEARCH, WebPermission.READ}),
    )


def require_web_permission(
    authorization: WebAuthorization | None,
    permission: WebPermission,
) -> None:
    """Deny by default before DNS, search or HTTP operations."""
    if (
        type(authorization) is not WebAuthorization
        or type(permission) is not WebPermission
        or authorization.agent is not AgentIdentity.RESEARCHER
        or permission not in authorization.permissions
    ):
        raise PermissionError("Operación web no autorizada.")
