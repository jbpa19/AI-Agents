"""
AI-AGENTS: Local-first multi-agent system.

Command-line interface for controlled workflows.
"""

import argparse
import sys

from agents.coordinator import Coordinator
from interfaces.web_authorization import grant_research_web
from interfaces.security_audit import AuditUnavailableError


def main():

    parser = argparse.ArgumentParser(
        description="AI-AGENTS: Local-first AI workflows"
    )

    parser.add_argument(
        "task",
        choices=["analysis", "research", "combined"]
    )

    parser.add_argument("--pv", type=float)
    parser.add_argument("--ev", type=float)
    parser.add_argument("--ac", type=float)
    parser.add_argument("--bac", type=float)
    parser.add_argument("--topic", type=str)

    parser.add_argument(
        "--allow-web",
        action="store_true",
        help="Explicitly authorize external web research"
    )

    parser.add_argument(
        "--save",
        action="store_true",
        help="Save the report locally"
    )

    args = parser.parse_args()

    values = (args.pv, args.ev, args.ac, args.bac)

    if args.task in ("analysis", "combined"):
        if any(value is None for value in values):
            parser.error(
                "Analysis requires --pv --ev --ac --bac"
            )

    if args.task in ("research", "combined"):
        if not args.allow_web:
            try:
                grant_research_web(False)  # record the denied request
            except AuditUnavailableError:
                parser.error("Security audit unavailable; request denied")
            except PermissionError:
                parser.error("Web research requires --allow-web; request denied")

        if not args.topic or not args.topic.strip():
            parser.error("Research requires --topic")

        if len(args.topic) > 500:
            parser.error("Research topic is too long")

        print(
            "[NOTICE] The research topic will be "
            "sent to an external search service."
        )

    coordinator = Coordinator(
        allow_web=args.allow_web
    )

    try:

        if args.task == "analysis":
            report = coordinator.analyze(*values)

        elif args.task == "research":
            report = coordinator.research(args.topic)

        else:
            report = coordinator.combined(
                *values,
                args.topic
            )

        print(report)

        if report.startswith("Error"):
            return 1

        if args.save:
            path = coordinator.document(
                report,
                args.task
            )
            print("\n[REPORT SAVED]", path)

        return 0

    except Exception as error:
        print(
            "[ERROR]",
            type(error).__name__,
            file=sys.stderr
        )
        return 1


if __name__ == "__main__":
    sys.exit(main())
