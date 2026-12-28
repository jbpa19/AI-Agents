"""Regression tests for explicit application-level web permissions."""

import unittest
from dataclasses import FrozenInstanceError
from types import SimpleNamespace
from unittest.mock import patch

from agents.coordinator import Coordinator
from agents import researcher
from interfaces.web_authorization import (
    AgentIdentity, WebAuthorization, WebPermission,
    grant_research_web, require_web_permission,
)
from tools import web_reader, web_search


URL = "https://example.test/article"


from interfaces.agent_identity import issue_agent_identity


def grant_for_test(allow_web, **kwargs):
    if allow_web is True:
        kwargs.setdefault("identity", issue_agent_identity(AgentIdentity.RESEARCHER))
    return grant_research_web(allow_web, **kwargs)


class TestWebAuthorization(unittest.TestCase):

    def setUp(self):
        identities = patch("interfaces.agent_identity._issued", {})
        identities.start()
        self.addCleanup(identities.stop)
        grants = patch("interfaces.web_authorization._active_grants", {})
        grants.start()
        self.addCleanup(grants.stop)
        audit = patch("interfaces.web_authorization.record_decision")
        audit.start()
        self.addCleanup(audit.stop)

    def test_grant_requires_explicit_true(self):
        with self.assertRaises(PermissionError):
            grant_for_test(False)

    def test_grant_rejects_non_boolean(self):
        for value in (1, "yes", None):
            with self.subTest(value=value):
                with self.assertRaises(TypeError):
                    grant_for_test(value)

    def test_research_context_is_immutable(self):
        context = grant_for_test(True)
        self.assertIs(context.agent, AgentIdentity.RESEARCHER)
        self.assertEqual(context.permissions, frozenset(WebPermission))
        with self.assertRaises(FrozenInstanceError):
            context.agent = AgentIdentity.ANALYST

    def test_invalid_identity_and_permission_types_rejected(self):
        with self.assertRaises(TypeError):
            WebAuthorization("researcher", frozenset(WebPermission))
        with self.assertRaises(TypeError):
            WebAuthorization(AgentIdentity.RESEARCHER, {"web:search"})
        with self.assertRaises(TypeError):
            WebAuthorization(AgentIdentity.RESEARCHER, frozenset({"web:read"}))

    def test_unknown_or_missing_context_denied(self):
        for value in (None, True, {"agent": "researcher"}, object()):
            with self.subTest(value=value):
                with self.assertRaises(PermissionError):
                    require_web_permission(value, WebPermission.READ)

    def test_non_researcher_denied_even_with_web_scopes(self):
        for agent in (AgentIdentity.ANALYST, AgentIdentity.DOCUMENTER,
                      AgentIdentity.COORDINATOR):
            context = WebAuthorization(agent, frozenset(WebPermission))
            with self.subTest(agent=agent):
                with self.assertRaises(PermissionError):
                    require_web_permission(context, WebPermission.SEARCH)
                with self.assertRaises(PermissionError):
                    require_web_permission(context, WebPermission.READ)

    def test_scopes_are_independent(self):
        context = grant_for_test(
            True, permissions=frozenset({WebPermission.SEARCH})
        )
        require_web_permission(context, WebPermission.SEARCH)
        with self.assertRaises(PermissionError):
            require_web_permission(context, WebPermission.READ)

    def test_direct_search_denied_before_external_service(self):
        with patch.object(web_search, "DDGS") as ddgs:
            with self.assertRaises(PermissionError):
                web_search.search_web("test")
            ddgs.assert_not_called()

    def test_direct_read_and_url_check_denied_before_dns(self):
        with patch.object(web_reader.socket, "getaddrinfo") as dns, \
             patch.object(web_reader.urllib3, "HTTPSConnectionPool") as pool:
            with self.assertRaises(PermissionError):
                web_reader.read_webpage(URL)
            with self.assertRaises(PermissionError):
                web_reader.is_safe_url(URL)
            with self.assertRaises(PermissionError):
                web_reader._resolve_safe_target(URL)
            dns.assert_not_called()
            pool.assert_not_called()

    def test_partial_context_cannot_read(self):
        context = grant_for_test(
            True, permissions=frozenset({WebPermission.SEARCH})
        )
        with patch.object(web_reader.socket, "getaddrinfo") as dns:
            with self.assertRaises(PermissionError):
                web_reader.read_webpage(URL, authorization=context)
            with self.assertRaises(PermissionError):
                web_reader.is_safe_url(URL, authorization=context)
            dns.assert_not_called()

    def test_read_only_context_cannot_search(self):
        context = grant_for_test(
            True, permissions=frozenset({WebPermission.READ})
        )
        with patch.object(web_search, "DDGS") as ddgs:
            with self.assertRaises(PermissionError):
                web_search.search_web("test", authorization=context)
            ddgs.assert_not_called()

    def test_authorized_search_executes_mock_service(self):
        context = grant_for_test(True)
        with patch.object(web_search, "DDGS") as ddgs:
            service = ddgs.return_value.__enter__.return_value
            service.text.return_value = [
                {"title": "Example", "href": URL, "body": "Description"}
            ]
            results = web_search.search_web("test", authorization=context)
            service.text.assert_called_once_with("test", max_results=5)
            self.assertEqual(results[0]["url"], URL)

    def test_direct_agent_denied_before_tools_or_model(self):
        with patch.object(researcher, "search_web") as search, \
             patch.object(researcher, "read_webpage") as read, \
             patch.object(researcher, "llm") as llm:
            with self.assertRaises(PermissionError):
                researcher.research("test")
            search.assert_not_called()
            read.assert_not_called()
            llm.invoke.assert_not_called()

    def test_partial_agent_context_denied_before_search(self):
        context = grant_for_test(
            True, permissions=frozenset({WebPermission.SEARCH})
        )
        with patch.object(researcher, "search_web") as search:
            with self.assertRaises(PermissionError):
                researcher.research("test", authorization=context)
            search.assert_not_called()

    def test_coordinator_propagates_same_context_to_both_tools(self):
        with patch.object(researcher, "search_web") as search, \
             patch.object(researcher, "read_webpage") as read, \
             patch.object(researcher, "llm") as llm:
            search.return_value = [
                {"title": "Example", "url": URL, "description": "Description"}
            ]
            read.return_value = {
                "success": True, "title": "Example", "content": "Article content"
            }
            llm.invoke.return_value = SimpleNamespace(content='{"status":"ok","claims":[{"kind":"interpretation","source_id":"S1","quote":"Article content","text":"Mock report"}]}')

            report = Coordinator(allow_web=True).research("test")

            self.assertIn("Mock report", report)
            context = search.call_args.kwargs["authorization"]
            self.assertIs(context, read.call_args.kwargs["authorization"])
            self.assertIs(context.agent, AgentIdentity.RESEARCHER)
            self.assertEqual(context.permissions, frozenset(WebPermission))
            self.assertEqual(search.call_args.args, ("test",))
            self.assertEqual(read.call_args.args, (URL,))

    def test_local_analysis_does_not_issue_web_authorization(self):
        with patch("agents.coordinator.grant_research_web") as grant, \
             patch("agents.analyst.analyze_project", return_value="Local"):
            result = Coordinator(allow_web=True).analyze(80, 70, 75, 100)
            self.assertEqual(result, "Local")
            grant.assert_not_called()


if __name__ == "__main__":
    unittest.main()
