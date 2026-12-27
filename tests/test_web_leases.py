"""Offline tests for temporary, task-scoped web authorization."""

from dataclasses import replace
import json
from pathlib import Path
import socket
import tempfile
import unittest
from unittest.mock import patch

from agents.coordinator import Coordinator
from interfaces import security_audit, web_authorization as policy
from interfaces.security_audit import AuditUnavailableError
from interfaces.web_authorization import (
    AgentIdentity, WebAuthorization, WebPermission, grant_research_web,
    require_web_permission, revoke_web_authorization,
)
from tools import web_reader, web_search


URL = "https://example.test/article"


from interfaces.agent_identity import issue_agent_identity


def grant_for_test(allow_web, **kwargs):
    if allow_web is True:
        kwargs.setdefault("identity", issue_agent_identity(AgentIdentity.RESEARCHER))
    return grant_research_web(allow_web, **kwargs)


class TestWebLeases(unittest.TestCase):

    def setUp(self):
        identities = patch("interfaces.agent_identity._issued", {})
        identities.start()
        self.addCleanup(identities.stop)
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        patches = [
            patch.object(security_audit, "AUDIT_DIR", Path(temp.name) / "logs"),
            patch.object(policy, "_active_grants", {}),
            patch.object(policy, "monotonic", return_value=100.0),
        ]
        for item in patches:
            item.start()
            self.addCleanup(item.stop)
        self.clock = policy.monotonic

    def records(self):
        path = security_audit.AUDIT_DIR / security_audit.AUDIT_FILENAME
        return [json.loads(line) for line in path.read_text().splitlines()]

    def test_default_lease_duration_logged(self):
        context = grant_for_test(True)
        self.assertEqual(self.records()[0]["ttl_seconds"], 300)
        self.clock.return_value = 399.99
        require_web_permission(context, WebPermission.READ)
        self.clock.return_value = 400.0
        with self.assertRaises(PermissionError):
            require_web_permission(context, WebPermission.READ)
        self.assertEqual(self.records()[-1]["reason"], "expired_grant")

    def test_short_lease_expiration_boundary(self):
        context = grant_for_test(True, ttl_seconds=5)
        self.clock.return_value = 104.99
        require_web_permission(context, WebPermission.SEARCH)
        self.clock.return_value = 105
        with self.assertRaises(PermissionError):
            require_web_permission(context, WebPermission.SEARCH)
        self.assertNotIn(context.request_id, policy._active_grants)

    def test_invalid_durations_deny_grant(self):
        for value in (0, -1, 901, True, 1.5, "SECRET-DURATION", None):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    grant_for_test(True, ttl_seconds=value)
        self.assertFalse(policy._active_grants)
        self.assertTrue(all(r["reason"] == "invalid_lease" for r in self.records()))
        self.assertNotIn("SECRET-DURATION", str(self.records()))

    def test_invalid_scope_deny_grant(self):
        for scopes in (frozenset(), {WebPermission.SEARCH}, frozenset({"private"})):
            with self.subTest(scopes=scopes):
                with self.assertRaises(ValueError):
                    grant_for_test(True, permissions=scopes)
        self.assertFalse(policy._active_grants)

    def test_maximum_duration_is_permitted(self):
        context = grant_for_test(True, ttl_seconds=900)
        self.assertEqual(self.records()[0]["ttl_seconds"], 900)
        require_web_permission(context, WebPermission.READ)

    def test_unissued_context_denied(self):
        fake = WebAuthorization(AgentIdentity.RESEARCHER, frozenset(WebPermission))
        with patch.object(web_search, "DDGS") as search:
            with self.assertRaises(PermissionError):
                web_search.search_web("test", authorization=fake)
            search.assert_not_called()
        self.assertEqual(self.records()[-1]["reason"], "inactive_grant")

    def test_copied_context_denied_even_with_same_id(self):
        context = grant_for_test(True)
        copy = replace(context)
        self.assertEqual(context, copy)
        self.assertIsNot(context, copy)
        with self.assertRaises(PermissionError):
            require_web_permission(copy, WebPermission.READ)
        require_web_permission(context, WebPermission.READ)

    def test_expired_search_denied_before_service(self):
        context = grant_for_test(True, ttl_seconds=1)
        self.clock.return_value = 101
        with patch.object(web_search, "DDGS") as search:
            with self.assertRaises(PermissionError):
                web_search.search_web("test", authorization=context)
            search.assert_not_called()

    def test_expired_reader_denied_before_dns(self):
        context = grant_for_test(True, ttl_seconds=1)
        self.clock.return_value = 101
        with patch.object(web_reader.socket, "getaddrinfo") as dns:
            with self.assertRaises(PermissionError):
                web_reader.read_webpage(URL, authorization=context)
            dns.assert_not_called()

    def test_expiration_during_dns_blocks_http_transport(self):
        context = grant_for_test(True, ttl_seconds=1)

        def simulated_dns(*args, **kwargs):
            self.clock.return_value = 101
            return [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP,
                     "", ("8.8.8.8", 443))]

        with patch.object(web_reader.socket, "getaddrinfo", side_effect=simulated_dns), \
             patch.object(web_reader.urllib3, "HTTPSConnectionPool") as pool:
            with self.assertRaises(PermissionError):
                web_reader.read_webpage(URL, authorization=context)
            pool.assert_not_called()
        self.assertEqual(self.records()[-1]["stage"], "http_reader")
        self.assertEqual(self.records()[-1]["reason"], "expired_grant")

    def test_revoke_and_verify_correlated_record(self):
        context = grant_for_test(True)
        self.assertTrue(revoke_web_authorization(context))
        with self.assertRaises(PermissionError):
            require_web_permission(context, WebPermission.READ)
        rows = self.records()
        self.assertEqual([r["event"] for r in rows],
                         ["grant", "revoke", "permission_check"])
        self.assertEqual(rows[1]["reason"], "grant_revoked")
        self.assertEqual(rows[2]["reason"], "inactive_grant")
        self.assertEqual({r["request_id"] for r in rows}, {str(context.request_id)})

    def test_revocation_is_idempotent(self):
        context = grant_for_test(True)
        self.assertTrue(revoke_web_authorization(context))
        self.assertFalse(revoke_web_authorization(context))
        self.assertEqual(self.records()[-1]["decision"], "denied")

    def test_copy_cannot_revoke_original(self):
        context = grant_for_test(True)
        self.assertFalse(revoke_web_authorization(replace(context)))
        require_web_permission(context, WebPermission.READ)

    def test_two_tasks_are_isolated(self):
        first = grant_for_test(True)
        second = grant_for_test(True)
        self.assertNotEqual(first.request_id, second.request_id)
        revoke_web_authorization(first)
        with self.assertRaises(PermissionError):
            require_web_permission(first, WebPermission.SEARCH)
        require_web_permission(second, WebPermission.SEARCH)

    def test_coordinator_revokes_after_success(self):
        with patch("agents.researcher.research", return_value="report") as research:
            self.assertEqual(Coordinator(True).research("test"), "report")
        context = research.call_args.kwargs["authorization"]
        self.assertNotIn(context.request_id, policy._active_grants)
        self.assertEqual(self.records()[-1]["event"], "revoke")
        with self.assertRaises(PermissionError):
            require_web_permission(context, WebPermission.SEARCH)

    def test_coordinator_revokes_after_exception(self):
        with patch("agents.researcher.research", side_effect=RuntimeError("test")) as research:
            with self.assertRaises(RuntimeError):
                Coordinator(True).research("test")
        context = research.call_args.kwargs["authorization"]
        self.assertNotIn(context.request_id, policy._active_grants)
        self.assertEqual(self.records()[-1]["reason"], "grant_revoked")

    def test_revocation_stays_effective_when_audit_fails(self):
        context = grant_for_test(True)
        with patch.object(policy, "record_decision", side_effect=AuditUnavailableError):
            with self.assertRaises(AuditUnavailableError):
                revoke_web_authorization(context)
        self.assertNotIn(context.request_id, policy._active_grants)
        with self.assertRaises(PermissionError):
            require_web_permission(context, WebPermission.READ)

    def test_grant_not_active_until_audit_succeeds(self):
        with patch.object(policy, "record_decision", side_effect=AuditUnavailableError):
            with self.assertRaises(AuditUnavailableError):
                grant_for_test(True)
        self.assertFalse(policy._active_grants)

    def test_grant_capacity_and_expiry_cleanup(self):
        with patch.object(policy, "MAX_ACTIVE_GRANTS", 1):
            context = grant_for_test(True, ttl_seconds=1)
            with self.assertRaises(PermissionError):
                grant_for_test(True)
            self.assertEqual(self.records()[-1]["reason"], "capacity_limit")
            self.clock.return_value = 101
            replacement = grant_for_test(True)
            self.assertNotIn(context.request_id, policy._active_grants)
            require_web_permission(replacement, WebPermission.SEARCH)

    def test_scoped_lease_only_allows_requested_permission(self):
        context = grant_for_test(True, permissions=frozenset({WebPermission.READ}))
        require_web_permission(context, WebPermission.READ)
        with self.assertRaises(PermissionError):
            require_web_permission(context, WebPermission.SEARCH)
        self.assertEqual(self.records()[-1]["reason"], "missing_scope")


if __name__ == "__main__":
    unittest.main()
