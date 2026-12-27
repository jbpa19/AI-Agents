"""
Controlled orchestration of specialized agents.

External research is disabled unless explicitly
authorized by the caller.
"""

from agents.documenter import save_report
from interfaces.web_authorization import grant_research_web, revoke_web_authorization
from interfaces.agent_identity import AgentIdentity, issue_agent_identity, retire_agent_identity


class Coordinator:
    """Coordinate supported tasks through explicit methods."""

    def __init__(self, allow_web: bool = False):
        if not isinstance(allow_web, bool):
            raise TypeError("allow_web debe ser booleano.")

        self._allow_web = allow_web

    def analyze(self, pv, ev, ac, bac) -> str:
        """Execute local project analysis."""

        from agents.analyst import analyze_project

        return analyze_project(pv, ev, ac, bac)

    def research(self, topic: str) -> str:
        """Execute explicitly authorized web research."""

        if not self._allow_web:
            grant_research_web(False)  # records and raises

        if not isinstance(topic, str) or not topic.strip():
            raise ValueError("Tema de investigación inválido.")

        if len(topic) > 500:
            raise ValueError(
                "El tema supera la longitud permitida."
            )

        from agents.researcher import research

        identity = issue_agent_identity(AgentIdentity.RESEARCHER)
        try:
            authorization = grant_research_web(self._allow_web, identity=identity)
            try:
                return research(topic.strip(), authorization=authorization)
            finally:
                revoke_web_authorization(authorization)
        finally:
            retire_agent_identity(identity)

    def combined(self, pv, ev, ac, bac, topic: str) -> str:
        """Combine local analysis and authorized research."""

        if not self._allow_web:
            grant_research_web(False)  # records and raises

        analysis = self.analyze(pv, ev, ac, bac)

        if analysis.startswith("Error"):
            return analysis

        research_report = self.research(topic)

        return (
            "## Análisis del proyecto\n\n"
            + analysis
            + "\n\n## Investigación complementaria\n\n"
            + research_report
        )

    def document(self, content: str, report_type: str):
        """Delegate local report storage."""

        return save_report(content, report_type)
