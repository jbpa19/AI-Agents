"""Offline tests for local policy-decision audit, privacy, and failure behavior."""

from contextlib import redirect_stderr
from datetime import datetime
from io import StringIO
import json
import os
from pathlib import Path
import stat
import tempfile
import unittest
from unittest.mock import patch
from uuid import UUID

from agents.coordinator import Coordinator
from interfaces import security_audit
from interfaces.security_audit import AuditUnavailableError, record_decision
from interfaces.web_authorization import (
    AgentIdentity, AuditStage, WebAuthorization, WebPermission,
    grant_research_web, require_web_permission,
)
from tools import web_reader, web_search
import main


from interfaces.agent_identity import issue_agent_identity


def grant_for_test(allow_web, **kwargs):
    if allow_web is True:
        kwargs.setdefault("identity", issue_agent_identity(AgentIdentity.RESEARCHER))
    return grant_research_web(allow_web, **kwargs)


class TestSecurityAudit(unittest.TestCase):

    def setUp(self):
        identities = patch("interfaces.agent_identity._issued", {})
        identities.start()
        self.addCleanup(identities.stop)
        grants = patch("interfaces.web_authorization._active_grants", {})
        grants.start()
        self.addCleanup(grants.stop)
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.directory = self.root / "logs"
        self.log = self.directory / security_audit.AUDIT_FILENAME
        patch_dir = patch.object(security_audit, "AUDIT_DIR", self.directory)
        patch_dir.start()
        self.addCleanup(patch_dir.stop)

    def records(self):
        return [json.loads(line) for line in
                self.log.read_text(encoding="utf-8").splitlines()]

    def test_grant_records_allowed_with_request_id(self):
        context = grant_for_test(True)
        row, = self.records()
        self.assertEqual(row["event"], "grant")
        self.assertEqual(row["agent"], "researcher")
        self.assertEqual(row["permission"], "web:grant")
        self.assertEqual(row["decision"], "allowed")
        self.assertEqual(row["reason"], "explicit_approval")
        self.assertEqual(UUID(row["request_id"]), context.request_id)
        self.assertIsNotNone(datetime.fromisoformat(row["timestamp_utc"]).tzinfo)

    def test_denied_grant_records_missing_approval(self):
        with self.assertRaises(PermissionError):
            grant_for_test(False)
        row, = self.records()
        self.assertEqual(row["reason"], "approval_missing")
        self.assertEqual(row["decision"], "denied")
        self.assertIsNone(row["request_id"])

    def test_invalid_approval_never_records_argument(self):
        with self.assertRaises(TypeError):
            grant_for_test("PRIVATE-APPROVAL")
        row, = self.records()
        self.assertEqual(row["reason"], "invalid_approval")
        self.assertNotIn("PRIVATE-APPROVAL", self.log.read_text())

    def test_correlated_checks_append_without_overwriting(self):
        context = grant_for_test(True)
        require_web_permission(context, WebPermission.SEARCH,
                               stage=AuditStage.SEARCH_TOOL)
        require_web_permission(context, WebPermission.READ,
                               stage=AuditStage.DNS_READER)
        rows = self.records()
        self.assertEqual(len(rows), 3)
        self.assertEqual({r["request_id"] for r in rows}, {str(context.request_id)})
        self.assertEqual([r["stage"] for r in rows],
                         ["grant", "search_tool", "dns_reader"])
        self.assertEqual([r["permission"] for r in rows],
                         ["web:grant", "web:search", "web:read"])

    def test_permissions_and_private_file_mode(self):
        grant_for_test(True)
        self.assertEqual(stat.S_IMODE(self.log.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(self.directory.stat().st_mode), 0o700)

    def test_denied_search_and_reader_do_not_log_user_content(self):
        with patch.object(web_search, "DDGS") as ddgs, \
             patch.object(web_reader.socket, "getaddrinfo") as dns:
            with self.assertRaises(PermissionError):
                web_search.search_web("PRIVATE-QUERY")
            with self.assertRaises(PermissionError):
                web_reader.read_webpage("https://example.test/private?key=SECRET")
            ddgs.assert_not_called()
            dns.assert_not_called()
        rows = self.records()
        self.assertEqual([r["decision"] for r in rows], ["denied", "denied"])
        self.assertEqual([r["agent"] for r in rows], ["unknown", "unknown"])
        self.assertNotIn("PRIVATE-QUERY", self.log.read_text())
        self.assertNotIn("example.test", self.log.read_text())
        self.assertNotIn("SECRET", self.log.read_text())

    def test_authorized_search_does_not_log_query_or_results(self):
        context = grant_for_test(True)
        with patch.object(web_search, "DDGS") as ddgs:
            service = ddgs.return_value.__enter__.return_value
            service.text.return_value = [
                {"title": "PRIVATE-TITLE", "href": "https://example.test",
                 "body": "PRIVATE-RESULT"}
            ]
            web_search.search_web("PRIVATE-QUERY", authorization=context)
        content = self.log.read_text()
        for value in ("PRIVATE-TITLE", "PRIVATE-RESULT",
                      "PRIVATE-QUERY", "example.test"):
            self.assertNotIn(value, content)
        self.assertEqual(self.records()[-1]["decision"], "allowed")

    def test_wrong_agent_and_missing_scope_are_distinguished(self):
        wrong = WebAuthorization(AgentIdentity.ANALYST, frozenset(WebPermission))
        limited = WebAuthorization(AgentIdentity.RESEARCHER,
                                   frozenset({WebPermission.SEARCH}))
        for context in (wrong, limited):
            with self.assertRaises(PermissionError):
                require_web_permission(context, WebPermission.READ)
        rows = self.records()
        self.assertEqual([r["reason"] for r in rows], ["wrong_agent", "missing_scope"])
        self.assertEqual([r["agent"] for r in rows], ["analyst", "researcher"])

    def test_invalid_permission_and_stage_are_not_logged_verbatim(self):
        context = grant_for_test(True)
        with self.assertRaises(PermissionError):
            require_web_permission(context, "PRIVATE-PERMISSION")
        with self.assertRaises(PermissionError):
            require_web_permission(context, WebPermission.READ,
                                   stage="PRIVATE-STAGE")
        rows = self.records()
        self.assertEqual(rows[-2]["permission"], "unknown")
        self.assertEqual(rows[-1]["stage"], "unknown")
        self.assertNotIn("PRIVATE", self.log.read_text())

    def test_unrecognized_metadata_refused(self):
        with self.assertRaises(ValueError):
            record_decision(event="grant", agent="PRIVATE-AGENT",
                            permission="web:grant", stage="grant",
                            decision="allowed", reason="explicit_approval")
        self.assertFalse(self.log.exists())

    def test_audit_failure_prevents_grant(self):
        with patch.object(security_audit.os, "open",
                          side_effect=OSError("PRIVATE-PATH")):
            with self.assertRaises(AuditUnavailableError) as error:
                grant_for_test(True)
        self.assertNotIn("PRIVATE-PATH", str(error.exception))

    def test_audit_failure_blocks_authorized_search_before_transport(self):
        context = grant_for_test(True)
        with patch.object(security_audit.os, "open", side_effect=OSError), \
             patch.object(web_search, "DDGS") as ddgs:
            with self.assertRaises(AuditUnavailableError):
                web_search.search_web("test", authorization=context)
            ddgs.assert_not_called()

    def test_audit_failure_blocks_authorized_reader_before_dns(self):
        context = grant_for_test(True)
        with patch.object(security_audit.os, "open", side_effect=OSError), \
             patch.object(web_reader.socket, "getaddrinfo") as dns:
            with self.assertRaises(AuditUnavailableError):
                web_reader.read_webpage("https://example.test", authorization=context)
            dns.assert_not_called()

    def test_denied_operation_stays_denied_if_logging_fails(self):
        with patch.object(security_audit.os, "open", side_effect=OSError), \
             patch.object(web_search, "DDGS") as ddgs:
            with self.assertRaises(PermissionError):
                web_search.search_web("test")
            ddgs.assert_not_called()

    def test_unsafe_existing_file_mode_rejected(self):
        grant_for_test(True)
        previous = self.log.read_bytes()
        self.log.chmod(0o644)
        with self.assertRaises(AuditUnavailableError):
            grant_for_test(True)
        self.assertEqual(self.log.read_bytes(), previous)

    def test_symlink_log_file_rejected(self):
        self.directory.mkdir(mode=0o700)
        target = self.root / "target.txt"
        target.write_text("unchanged")
        self.log.symlink_to(target)
        with self.assertRaises(AuditUnavailableError):
            grant_for_test(True)
        self.assertEqual(target.read_text(), "unchanged")

    def test_symlink_log_directory_rejected(self):
        target = self.root / "other"
        target.mkdir(mode=0o700)
        self.directory.symlink_to(target, target_is_directory=True)
        with self.assertRaises(AuditUnavailableError):
            grant_for_test(True)
        self.assertFalse((target / security_audit.AUDIT_FILENAME).exists())

    def test_denied_coordinator_research_and_combined_recorded(self):
        coordinator = Coordinator()
        with self.assertRaises(PermissionError):
            coordinator.research("PRIVATE-TOPIC")
        with self.assertRaises(PermissionError):
            coordinator.combined(80, 70, 75, 100, "PRIVATE-TOPIC")
        self.assertEqual([r["decision"] for r in self.records()], ["denied", "denied"])
        self.assertNotIn("PRIVATE-TOPIC", self.log.read_text())

    def test_cli_denial_is_recorded_without_topic(self):
        with patch("sys.argv", ["main.py", "research", "--topic", "PRIVATE-TOPIC"]), \
             redirect_stderr(StringIO()):
            with self.assertRaises(SystemExit) as error:
                main.main()
            self.assertEqual(error.exception.code, 2)
        self.assertEqual(self.records()[0]["decision"], "denied")
        self.assertNotIn("PRIVATE-TOPIC", self.log.read_text())


if __name__ == "__main__":
    unittest.main()
