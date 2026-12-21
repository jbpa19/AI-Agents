"""
Local report generation agent.

Stores reports without executing their contents
or transmitting information to external services.
"""

from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4


REPORTS_DIR = (
    Path(__file__).resolve().parents[1] / "reports"
)


def save_report(content: str, report_type: str) -> Path:
    """Save a report locally without overwriting files."""

    allowed_types = {
        "analysis",
        "research",
        "combined",
    }

    if report_type not in allowed_types:
        raise ValueError("Tipo de informe no permitido.")

    if not isinstance(content, str) or not content.strip():
        raise ValueError("El informe no contiene texto válido.")

    if REPORTS_DIR.is_symlink():
        raise ValueError("Directorio de informes no permitido.")

    REPORTS_DIR.mkdir(parents=True, exist_ok=True)

    timestamp = datetime.now(timezone.utc).strftime(
        "%Y%m%d_%H%M%S"
    )

    identifier = uuid4().hex[:12]

    filename = (
        f"{report_type}_{timestamp}_{identifier}.md"
    )

    path = REPORTS_DIR / filename

    with path.open("x", encoding="utf-8") as file:
        file.write("# AI-AGENTS Report\n\n")
        file.write(f"Report type: {report_type}\n\n")
        file.write(content)
        file.write("\n")

    return path
