from ddgs import DDGS


def search_web(query: str, max_results: int = 5):
    """
    Busca información en Internet y devuelve
    título, URL y descripción de cada resultado.
    """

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
    query = input("¿Qué deseas investigar? ")

    results = search_web(query)

    for number, result in enumerate(results, 1):
        print(f"\nResultado {number}")
        print("Título:", result["title"])
        print("URL:", result["url"])
        print("Descripción:", result["description"])
