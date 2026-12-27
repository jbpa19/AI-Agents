"""Offline tests for process-local agent attestation."""
from dataclasses import replace
import unittest
from unittest.mock import patch
from uuid import uuid4

from agents.coordinator import Coordinator
from interfaces import agent_identity as identity
from interfaces import web_authorization as policy
from interfaces.agent_identity import AgentIdentity, AgentCredential
from interfaces.web_authorization import WebPermission


class TestAgentIdentity(unittest.TestCase):
    def setUp(self):
        self.clock = patch.object(identity, "monotonic", return_value=100.0)
        self.clock.start()
        self.addCleanup(self.clock.stop)
        for module, name in ((identity, "_issued"), (policy, "_active_grants")):
            p = patch.object(module, name, {})
            p.start()
            self.addCleanup(p.stop)
        p = patch.object(policy, "record_decision")
        self.audit = p.start()
        self.addCleanup(p.stop)

    def issue(self, role=AgentIdentity.RESEARCHER):
        return identity.issue_agent_identity(role)

    def test_issued_identity_verifies(self):
        credential = self.issue()
        self.assertTrue(identity.verify_agent_identity(credential))
        self.assertEqual(len(credential.signature), 32)

    def test_role_tampering(self):
        credential = self.issue()
        self.assertFalse(identity.verify_agent_identity(replace(credential, role=AgentIdentity.ANALYST)))

    def test_signature_tampering(self):
        credential = self.issue()
        self.assertFalse(identity.verify_agent_identity(replace(credential, signature=b"x" * 32)))

    def test_instance_tampering(self):
        credential = self.issue()
        self.assertFalse(identity.verify_agent_identity(replace(credential, instance_id=uuid4())))

    def test_copy_rejected(self):
        credential = self.issue()
        self.assertFalse(identity.verify_agent_identity(replace(credential)))

    def test_counterfeit_rejected(self):
        self.assertFalse(identity.verify_agent_identity(AgentCredential(AgentIdentity.RESEARCHER, uuid4(), b"x" * 32)))

    def test_malformed_credentials_rejected(self):
        for credential in (None, True, "researcher", AgentCredential("researcher", uuid4(), b"x" * 32),
                           AgentCredential(AgentIdentity.RESEARCHER, uuid4(), "bad")):
            with self.subTest(credential=credential):
                self.assertFalse(identity.verify_agent_identity(credential))

    def test_invalid_issuer_role(self):
        with self.assertRaises(TypeError):
            self.issue("researcher")

    def test_grant_without_identity_denied(self):
        with self.assertRaises(PermissionError):
            policy.grant_research_web(True)
        self.assertEqual(self.audit.call_args.kwargs["reason"], "identity_unverified")

    def test_non_researcher_role_denied(self):
        credential = self.issue(AgentIdentity.ANALYST)
        with self.assertRaises(PermissionError):
            policy.grant_research_web(True, identity=credential)
        self.assertTrue(self.audit.call_args.kwargs["identity_verified"])
        self.assertEqual(self.audit.call_args.kwargs["reason"], "wrong_agent")

    def test_identity_single_claim(self):
        credential = self.issue()
        context = policy.grant_research_web(True, identity=credential)
        with self.assertRaises(PermissionError):
            policy.grant_research_web(True, identity=credential)
        self.assertEqual(self.audit.call_args.kwargs["reason"], "identity_already_claimed")
        policy.require_web_permission(context, WebPermission.READ)

    def test_unique_instance_ids(self):
        self.assertNotEqual(self.issue().instance_id, self.issue().instance_id)

    def test_retired_identity_denies_active_lease(self):
        credential = self.issue()
        context = policy.grant_research_web(True, identity=credential)
        self.assertTrue(identity.retire_agent_identity(credential))
        with self.assertRaises(PermissionError):
            policy.require_web_permission(context, WebPermission.SEARCH)
        self.assertEqual(self.audit.call_args.kwargs["reason"], "identity_unverified")
        self.assertNotIn(context.request_id, policy._active_grants)

    def test_identity_expiry_boundary(self):
        credential = self.issue()
        identity.monotonic.return_value = 999.99
        self.assertTrue(identity.verify_agent_identity(credential))
        identity.monotonic.return_value = 1000.0
        self.assertFalse(identity.verify_agent_identity(credential))

    def test_expired_identity_denies_lease(self):
        credential = self.issue()
        context = policy.grant_research_web(True, identity=credential)
        identity.monotonic.return_value = 1000.0
        with self.assertRaises(PermissionError):
            policy.require_web_permission(context, WebPermission.READ)

    def test_revocation_retires_identity(self):
        credential = self.issue()
        context = policy.grant_research_web(True, identity=credential)
        self.assertTrue(policy.revoke_web_authorization(context))
        self.assertFalse(identity.verify_agent_identity(credential))

    def test_audit_correlation_without_signature(self):
        credential = self.issue()
        context = policy.grant_research_web(True, identity=credential)
        policy.require_web_permission(context, WebPermission.READ)
        policy.revoke_web_authorization(context)
        for call in self.audit.call_args_list:
            self.assertTrue(call.kwargs["identity_verified"])
            self.assertEqual(call.kwargs["agent_instance_id"], credential.instance_id)
            self.assertNotIn("signature", call.kwargs)
            self.assertNotIn("credential", call.kwargs)
        self.assertNotIn(repr(credential.signature), repr(credential))

    def test_identity_capacity_and_expiry_cleanup(self):
        with patch.object(identity, "MAX_ACTIVE_IDENTITIES", 1):
            self.issue()
            with self.assertRaises(PermissionError):
                self.issue()
            identity.monotonic.return_value = 1000.0
            self.assertTrue(identity.verify_agent_identity(self.issue()))

    def test_fork_reset_invalidates_identity(self):
        credential = self.issue()
        with patch.object(identity, "_key", identity._key), patch.object(identity, "_lock", identity._lock):
            identity._reset_after_fork()
            self.assertFalse(identity.verify_agent_identity(credential))
            self.assertTrue(identity.verify_agent_identity(self.issue()))

    def test_grant_audit_failure_retires_identity(self):
        credential = self.issue()
        self.audit.side_effect = OSError("simulated audit failure")
        with self.assertRaises(OSError):
            policy.grant_research_web(True, identity=credential)
        self.assertFalse(identity.verify_agent_identity(credential))
        self.assertFalse(policy._active_grants)

    def test_coordinator_retires_each_task(self):
        seen = []
        def research(topic, *, authorization):
            self.assertTrue(identity.verify_agent_identity(authorization.credential))
            seen.append(authorization.credential.instance_id)
            return "report"
        with patch("agents.researcher.research", side_effect=research):
            coordinator = Coordinator(allow_web=True)
            coordinator.research("first")
            coordinator.research("second")
        self.assertEqual(len(set(seen)), 2)
        self.assertFalse(identity._issued)
        self.assertFalse(policy._active_grants)

    def test_coordinator_retires_on_error(self):
        with patch("agents.researcher.research", side_effect=RuntimeError("test")):
            with self.assertRaises(RuntimeError):
                Coordinator(allow_web=True).research("test")
        self.assertFalse(identity._issued)
        self.assertFalse(policy._active_grants)
