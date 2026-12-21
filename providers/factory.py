"""
Fábrica de proveedores LLM.

Permite seleccionar e instanciar un proveedor
a partir de la configuración del sistema,
sin acoplar los agentes a implementaciones concretas.
"""

from interfaces.llm_provider import LLMProvider


def create_llm_provider(config: dict) -> LLMProvider:
    """
    Crea un proveedor LLM según la configuración recibida.
    """

    provider = config.get("provider")

    if provider == "ollama":
        from providers.ollama_provider import OllamaProvider

        return OllamaProvider(config)

    raise ValueError(
        f"Proveedor LLM no soportado: {provider!r}"
    )