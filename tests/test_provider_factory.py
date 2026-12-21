"""
Pruebas unitarias de la fábrica de proveedores LLM.
"""

import unittest

from config import ANALYST_CONFIG
from interfaces.llm_provider import LLMProvider
from providers.factory import create_llm_provider
from providers.ollama_provider import OllamaProvider


class TestProviderFactory(unittest.TestCase):

    def test_provider_contract(self):
        """Verifica el cumplimiento del contrato común."""
        provider = create_llm_provider(ANALYST_CONFIG)

        self.assertIsInstance(provider, LLMProvider)

    def test_ollama_selection(self):
        """Verifica la selección correcta de Ollama."""
        provider = create_llm_provider(ANALYST_CONFIG)

        self.assertIsInstance(provider, OllamaProvider)

    def test_invoke_available(self):
        """Verifica la disponibilidad del método invoke."""
        provider = create_llm_provider(ANALYST_CONFIG)

        self.assertTrue(callable(provider.invoke))

    def test_unknown_provider(self):
        """Verifica el rechazo de proveedores desconocidos."""
        with self.assertRaises(ValueError):
            create_llm_provider(
                {"provider": "desconocido"}
            )

    def test_missing_provider(self):
        """Verifica el rechazo de un proveedor ausente."""
        with self.assertRaises(ValueError):
            create_llm_provider({})

    def test_null_provider(self):
        """Verifica el rechazo de un proveedor nulo."""
        with self.assertRaises(ValueError):
            create_llm_provider({"provider": None})


if __name__ == "__main__":
    unittest.main()