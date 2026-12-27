from ddgs import DDGS
from interfaces.web_authorization import (
    AuditStage, WebAuthorization, WebPermission, require_web_permission,
)


def search_web(
    query: str, max_results: int = 5, *,
    authorization: WebAuthorization | None = None,
):
    """
    Busca información en Internet y devuelve
    título, URL y descripción de cada resultado.
    """

    require_web_permission(
        authorization, WebPermission.SEARCH, stage=AuditStage.SEARCH_TOOL
    )

    try:
        with DDGS() as ddgs:
            results = list(
                ddgs.text(
                    query,
                    max_results=max_results
                )
            )

        return [
            {
                "title": item.get("title", ""),
                "url": item.get("href", ""),
                "description": item.get("body", "")
            }
            for item in results
        ]

    except Exception as error:
        return [{
            "title": "Error de búsqueda",
            "url": "",
            "description": str(error)
        }]


if __name__ == "__main__":
    raise SystemExit("Use python main.py research --topic TOPIC --allow-web")
