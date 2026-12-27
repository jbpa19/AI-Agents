"""Ephemeral, process-local agent attestation for trusted Python orchestration.

HMAC authenticates the issued role and instance ID. The registry requires the
original issued object and a single claim. This is not an isolation boundary:
arbitrary Python in the process can invoke the issuer or inspect its state.
"""

from dataclasses import dataclass, field
from enum import Enum
import hashlib
import hmac
import os
import secrets
from threading import RLock
from time import monotonic
from uuid import UUID, uuid4


class AgentIdentity(Enum):
    RESEARCHER = "researcher"
    ANALYST = "analyst"
    DOCUMENTER = "documenter"
    COORDINATOR = "coordinator"


@dataclass(frozen=True)
class AgentCredential:
    role: AgentIdentity
    instance_id: UUID
    signature: bytes = field(repr=False)


@dataclass
class _IssuedIdentity:
    credential: AgentCredential
    expires_at: float
    claimed: bool = False


IDENTITY_TTL_SECONDS = 900
MAX_ACTIVE_IDENTITIES = 256
_key = secrets.token_bytes(32)
_issued: dict[UUID, _IssuedIdentity] = {}
_lock = RLock()


def _reset_after_fork():
    global _key, _issued, _lock
    _key = secrets.token_bytes(32)
    _issued = {}
    _lock = RLock()


if hasattr(os, "register_at_fork"):
    os.register_at_fork(after_in_child=_reset_after_fork)


def _signature(role: AgentIdentity, instance_id: UUID) -> bytes:
    message = b"AI-AGENTS/agent-identity/v1\x00" + role.value.encode("ascii") + b"\x00" + instance_id.bytes
    return hmac.new(_key, message, hashlib.sha256).digest()


def issue_agent_identity(role: AgentIdentity) -> AgentCredential:
    """Trusted issuer: create an ephemeral role-bound instance credential."""
    if type(role) is not AgentIdentity:
        raise TypeError("Invalid agent role.")
    with _lock:
        now = monotonic()
        for identifier, entry in list(_issued.items()):
            if now >= entry.expires_at:
                del _issued[identifier]
        if len(_issued) >= MAX_ACTIVE_IDENTITIES:
            raise PermissionError("Límite de identidades activas.")
        identifier = uuid4()
        credential = AgentCredential(role, identifier, _signature(role, identifier))
        _issued[identifier] = _IssuedIdentity(credential, now + IDENTITY_TTL_SECONDS)
        return credential


def _verified_entry(credential: AgentCredential | None) -> _IssuedIdentity | None:
    """Called under lock; reject malformed, counterfeit or expired identities."""
    if (type(credential) is not AgentCredential
            or type(credential.role) is not AgentIdentity
            or type(credential.instance_id) is not UUID
            or type(credential.signature) is not bytes
            or len(credential.signature) != hashlib.sha256().digest_size):
        return None
    if not hmac.compare_digest(credential.signature, _signature(credential.role, credential.instance_id)):
        return None
    entry = _issued.get(credential.instance_id)
    if entry is None or entry.credential is not credential:
        return None
    if monotonic() >= entry.expires_at:
        del _issued[credential.instance_id]
        return None
    return entry


def verify_agent_identity(credential: AgentCredential | None) -> bool:
    with _lock:
        return _verified_entry(credential) is not None


def claim_agent_identity(credential: AgentCredential | None) -> bool:
    """Consume one identity for at most one task authorization."""
    with _lock:
        entry = _verified_entry(credential)
        if entry is None or entry.claimed:
            return False
        entry.claimed = True
        return True


def retire_agent_identity(credential: AgentCredential | None) -> bool:
    """Remove only the original credential, even if it has expired."""
    if type(credential) is not AgentCredential or type(credential.instance_id) is not UUID:
        return False
    with _lock:
        entry = _issued.get(credential.instance_id)
        if entry is None or entry.credential is not credential:
            return False
        del _issued[credential.instance_id]
        return True
