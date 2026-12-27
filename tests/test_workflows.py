import unittest
import tempfile

from pathlib import Path
from unittest.mock import patch

from agents.coordinator import Coordinator
from agents.documenter import save_report
from interfaces.web_authorization import AgentIdentity, WebPermission


class TestCoordinator(unittest.TestCase):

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

    def test_web_disabled_by_default(self):
        coordinator = Coordinator()

        with patch("agents.researcher.research") as mock:
            with self.assertRaises(PermissionError):
                coordinator.research("Test topic")

            mock.assert_not_called()

    def test_invalid_permission_type(self):
        with self.assertRaises(TypeError):
            Coordinator(allow_web="yes")

    def test_authorized_research(self):
        coordinator = Coordinator(allow_web=True)

        with patch("agents.researcher.research") as mock:
            mock.return_value = "Research report"

            result = coordinator.research("Test topic")

            self.assertEqual(result, "Research report")
            mock.assert_called_once()
            self.assertEqual(mock.call_args.args, ("Test topic",))
            authorization = mock.call_args.kwargs["authorization"]
            self.assertIs(authorization.agent, AgentIdentity.RESEARCHER)
            self.assertEqual(authorization.permissions, frozenset(WebPermission))

    def test_invalid_research_topic(self):
        coordinator = Coordinator(allow_web=True)

        for topic in ("", " ", None, 123, "a" * 501):
            with self.subTest(topic=repr(topic)):
                with self.assertRaises(ValueError):
                    coordinator.research(topic)

    def test_local_analysis(self):
        coordinator = Coordinator()

        with patch("agents.analyst.analyze_project") as mock:
            mock.return_value = "Analysis report"

            result = coordinator.analyze(
                80000, 70000, 75000, 100000
            )

            self.assertEqual(result, "Analysis report")

            mock.assert_called_once_with(
                80000, 70000, 75000, 100000
            )

    def test_combined_workflow(self):
        coordinator = Coordinator(allow_web=True)

        with patch.object(
            coordinator, "analyze",
            return_value="Analysis report"
        ):
            with patch.object(
                coordinator, "research",
                return_value="Research report"
            ):
                result = coordinator.combined(
                    80000, 70000, 75000, 100000,
                    "Test topic"
                )

        self.assertIn("Analysis report", result)
        self.assertIn("Research report", result)

    def test_combined_without_permission(self):
        coordinator = Coordinator()

        with patch.object(coordinator, "analyze") as mock:
            with self.assertRaises(PermissionError):
                coordinator.combined(
                    80000, 70000, 75000, 100000,
                    "Test topic"
                )

            mock.assert_not_called()

    def test_analysis_failure_stops_workflow(self):
        coordinator = Coordinator(allow_web=True)

        with patch.object(
            coordinator, "analyze",
            return_value="Error en los datos"
        ):
            with patch.object(
                coordinator, "research"
            ) as mock:

                result = coordinator.combined(
                    0, 70000, 75000, 100000,
                    "Test topic"
                )

                mock.assert_not_called()

        self.assertEqual(result, "Error en los datos")

    def test_document_delegation(self):
        coordinator = Coordinator()

        with patch("agents.coordinator.save_report") as mock:
            coordinator.document("Report", "analysis")
            mock.assert_called_once_with(
                "Report", "analysis"
            )


class TestDocumenter(unittest.TestCase):

    def test_save_report(self):
        with tempfile.TemporaryDirectory() as directory:
            with patch(
                "agents.documenter.REPORTS_DIR",
                Path(directory)
            ):
                path = save_report(
                    "Test content", "analysis"
                )

                self.assertTrue(path.is_file())
                self.assertEqual(path.suffix, ".md")
                self.assertIn(
                    "Test content",
                    path.read_text(encoding="utf-8")
                )

    def test_unique_reports(self):
        with tempfile.TemporaryDirectory() as directory:
            with patch(
                "agents.documenter.REPORTS_DIR",
                Path(directory)
            ):
                first = save_report("First", "analysis")
                second = save_report("Second", "analysis")

                self.assertNotEqual(first, second)

    def test_invalid_report_type(self):
        for report_type in ("unknown", "../outside"):
            with self.subTest(report_type=report_type):
                with self.assertRaises(ValueError):
                    save_report("Content", report_type)

    def test_invalid_content(self):
        for content in ("", " ", None, 123):
            with self.subTest(content=repr(content)):
                with self.assertRaises(ValueError):
                    save_report(content, "analysis")


if __name__ == "__main__":
    unittest.main()
