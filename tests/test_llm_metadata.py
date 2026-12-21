"""
Pruebas unitarias del contrato híbrido de metadatos LLM.

Verifica la estandarización, independencia y extensibilidad
de los metadatos de los proveedores.
"""

import unittest

from interfaces.llm_provider import LLMMetadata


class TestLLMMetadata(unittest.TestCase):

    def test_optional_identification(self):
        """Verifica la identificación tecnológica opcional."""
        metadata = LLMMetadata()

        self.assertIsNone(metadata.provider)
        self.assertIsNone(metadata.model)

    def test_unavailable_metrics(self):
        """Verifica la representación de métricas ausentes."""
        metadata = LLMMetadata()

        fields = [
            "total_time_seconds",
            "load_time_seconds",
            "prompt_time_seconds",
            "generation_time_seconds",
            "input_tokens",
            "output_tokens",
        ]

        for name in fields:
            with self.subTest(field=name):
                self.assertIsNone(getattr(metadata, name))

    def test_optional_finish_reason(self):
        """Verifica el estado de finalización opcional."""
        metadata = LLMMetadata()

        self.assertIsNone(metadata.finish_reason)

    def test_default_extensions(self):
        """Verifica la inicialización de extensiones."""
        metadata = LLMMetadata()

        self.assertEqual(metadata.extra, {})

    def test_extension_independence(self):
        """Verifica la independencia entre instancias."""
        first = LLMMetadata()
        second = LLMMetadata()

        self.assertIsNot(first.extra, second.extra)

        first.extra["custom_metric"] = 100

        self.assertNotIn("custom_metric", second.extra)

    def test_common_fields(self):
        """Verifica la configuración de campos comunes."""
        values = {
            "provider": "test_provider",
            "model": "test_model",
            "total_time_seconds": 10.5,
            "load_time_seconds": 0.5,
            "prompt_time_seconds": 4.0,
            "generation_time_seconds": 6.0,
            "input_tokens": 100,
            "output_tokens": 50,
            "finish_reason": "stop",
        }

        metadata = LLMMetadata(**values)

        for name, expected in values.items():
            with self.subTest(field=name):
                self.assertEqual(
                    getattr(metadata, name),
                    expected
                )

    def test_extensibility(self):
        """Verifica la incorporación de datos adicionales."""
        metadata = LLMMetadata(
            extra={
                "custom_metric": 100,
                "custom_capability": True,
                "custom_information": {
                    "format": "structured"
                },
            }
        )

        self.assertEqual(
            metadata.extra["custom_metric"],
            100
        )

        self.assertIs(
            metadata.extra["custom_capability"],
            True
        )

        self.assertEqual(
            metadata.extra["custom_information"]["format"],
            "structured"
        )


if __name__ == "__main__":
    unittest.main()