"""
Pruebas automatizadas del proveedor Ollama.

Verifican el contrato común, la configuración,
la normalización de metadatos y la propagación
de excepciones sin ejecutar inferencias reales.
"""

import unittest
from unittest.mock import patch, Mock
from types import SimpleNamespace
from inspect import isabstract

from config import ANALYST_CONFIG

from interfaces.llm_provider import (
    LLMMetadata,
    LLMProvider,
    LLMResponse,
)

from providers.ollama_provider import OllamaProvider


class TestOllamaProvider(unittest.TestCase):

    def setUp(self):
        self.provider = OllamaProvider(ANALYST_CONFIG)

    def test_provider_contract(self):
        """Verifica la implementación del contrato LLM."""

        self.assertTrue(isabstract(LLMProvider))
        self.assertFalse(isabstract(OllamaProvider))
        self.assertIsInstance(self.provider, LLMProvider)
        self.assertTrue(callable(self.provider.invoke))

    def test_provider_configuration(self):
        """Verifica los parámetros de configuración."""

        parameters = [
            "model",
            "temperature",
            "reasoning",
            "num_predict",
            "keep_alive",
        ]

        for parameter in parameters:
            with self.subTest(parameter=parameter):
                self.assertEqual(
                    getattr(self.provider._client, parameter),
                    ANALYST_CONFIG[parameter]
                )

    def test_valid_response(self):
        """Verifica la adaptación de una respuesta válida."""

        simulated_response = SimpleNamespace(
            content="Respuesta simulada.",
            response_metadata={
                "model": "qwen3:1.7b",
                "total_duration": 5000000000,
                "load_duration": 500000000,
                "prompt_eval_duration": 1500000000,
                "eval_duration": 3000000000,
                "prompt_eval_count": 30,
                "eval_count": 15,
                "done_reason": "stop",
                "done": True,
            }
        )

        mock_client = Mock()
        mock_client.invoke.return_value = simulated_response

        with patch.object(
            self.provider, "_client", mock_client
        ):
            response = self.provider.invoke("Prueba")

        self.assertIsInstance(response, LLMResponse)
        self.assertIsInstance(response.metadata, LLMMetadata)

        self.assertEqual(
            response.content,
            simulated_response.content
        )

        expected_metadata = LLMMetadata(
            provider="ollama",
            model="qwen3:1.7b",
            total_time_seconds=5.0,
            load_time_seconds=0.5,
            prompt_time_seconds=1.5,
            generation_time_seconds=3.0,
            input_tokens=30,
            output_tokens=15,
            finish_reason="stop",
            extra={
                "done": True,
                "original_finish_reason": "stop",
            }
        )

        self.assertEqual(
            response.metadata,
            expected_metadata
        )

        mock_client.invoke.assert_called_once_with("Prueba")

    def test_metadata_independence(self):
        """Verifica la independencia de los metadatos."""

        original_metadata = {"done_reason": "stop"}

        mock_client = Mock()
        mock_client.invoke.return_value = SimpleNamespace(
            content="Respuesta simulada.",
            response_metadata=original_metadata
        )

        with patch.object(
            self.provider, "_client", mock_client
        ):
            first = self.provider.invoke("Primera prueba")
            second = self.provider.invoke("Segunda prueba")

        self.assertIsNot(first.metadata, second.metadata)

        self.assertIsNot(
            first.metadata.extra,
            second.metadata.extra
        )

        first.metadata.extra["test"] = True
        first.metadata.finish_reason = "length"

        self.assertNotIn("test", second.metadata.extra)
        self.assertNotIn("test", original_metadata)

        self.assertEqual(
            second.metadata.finish_reason,
            "stop"
        )

        self.assertEqual(
            original_metadata,
            {"done_reason": "stop"}
        )

    def test_missing_metadata(self):
        """Verifica respuestas sin metadatos."""

        mock_client = Mock()
        mock_client.invoke.return_value = SimpleNamespace(
            content="Respuesta sin metadatos."
        )

        with patch.object(
            self.provider, "_client", mock_client
        ):
            response = self.provider.invoke("Prueba")

        self.assertEqual(
            response.metadata,
            LLMMetadata(provider="ollama")
        )

        self.assertEqual(
            response.content,
            "Respuesta sin metadatos."
        )

    def test_null_metadata(self):
        """Verifica respuestas con metadatos nulos."""

        mock_client = Mock()
        mock_client.invoke.return_value = SimpleNamespace(
            content="Respuesta con metadatos nulos.",
            response_metadata=None
        )

        with patch.object(
            self.provider, "_client", mock_client
        ):
            response = self.provider.invoke("Prueba")

        self.assertEqual(
            response.metadata,
            LLMMetadata(provider="ollama")
        )

        self.assertEqual(
            response.content,
            "Respuesta con metadatos nulos."
        )

    def test_connection_failure(self):
        """Verifica la propagación de fallos de conexión."""

        mock_client = Mock()
        mock_client.invoke.side_effect = ConnectionError(
            "Fallo simulado de conexión"
        )

        with patch.object(
            self.provider, "_client", mock_client
        ):
            with self.assertRaises(ConnectionError):
                self.provider.invoke("Prueba")

    def test_response_metadata_default(self):
        """Verifica metadatos independientes por respuesta."""

        first = LLMResponse(content="Primera respuesta")
        second = LLMResponse(content="Segunda respuesta")

        self.assertIsInstance(first.metadata, LLMMetadata)
        self.assertIsInstance(second.metadata, LLMMetadata)

        self.assertEqual(first.metadata, LLMMetadata())
        self.assertEqual(second.metadata, LLMMetadata())

        self.assertIsNot(first.metadata, second.metadata)

        self.assertIsNot(
            first.metadata.extra,
            second.metadata.extra
        )

        first.metadata.extra["test"] = True
        first.metadata.provider = "test_provider"

        self.assertEqual(second.metadata, LLMMetadata())


if __name__ == "__main__":
    unittest.main()