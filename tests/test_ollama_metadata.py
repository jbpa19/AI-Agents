"""
Pruebas unitarias de normalización de metadatos de Ollama.

Verifica la conversión, validación, extensibilidad
y tolerancia a datos incorrectos del adaptador.
"""

import unittest

from interfaces.llm_provider import LLMMetadata

from providers.ollama_provider import (
    _nanoseconds_to_seconds,
    _validate_token_count,
    _normalize_finish_reason,
    _validate_identifier,
    _extract_extra_metadata,
    _normalize_metadata,
)


class TestOllamaMetadata(unittest.TestCase):

    def test_time_conversion(self):
        """Verifica la conversión de métricas temporales."""

        cases = [
            (1000000000, 1.0),
            (2500000000, 2.5),
            (500000000, 0.5),
            (0, 0.0),
            (None, None),
            (-1000, None),
            ("1000", None),
            (True, None),
            (False, None),
            (float("nan"), None),
            (float("inf"), None),
            (float("-inf"), None),
            (10**400, None),
        ]

        for value, expected in cases:
            with self.subTest(value=repr(value)):
                self.assertEqual(
                    _nanoseconds_to_seconds(value),
                    expected
                )

    def test_token_validation(self):
        """Verifica la validación del consumo de tokens."""

        cases = [
            (100, 100),
            (1, 1),
            (0, 0),
            (10**30, 10**30),
            (None, None),
            (-10, None),
            (10.5, None),
            (10.0, None),
            ("100", None),
            (True, None),
            (False, None),
            (float("nan"), None),
            (float("inf"), None),
            (float("-inf"), None),
            ([], None),
            ({}, None),
        ]

        for value, expected in cases:
            with self.subTest(value=repr(value)):
                self.assertEqual(
                    _validate_token_count(value),
                    expected
                )

    def test_finish_reason(self):
        """Verifica la normalización de finalización."""

        cases = [
            ("stop", "stop"),
            ("length", "length"),
            ("STOP", "stop"),
            ("LENGTH", "length"),
            (" stop ", "stop"),
            (" length ", "length"),
            ("new_status", "unknown"),
            ("error", "unknown"),
            ("tool_calls", "unknown"),
            ("content_filter", "unknown"),
            (None, None),
            ("", None),
            ("   ", None),
            (123, "unknown"),
            (True, "unknown"),
            ([], "unknown"),
            ({}, "unknown"),
        ]

        for value, expected in cases:
            with self.subTest(value=repr(value)):
                self.assertEqual(
                    _normalize_finish_reason(value),
                    expected
                )

    def test_identifier_validation(self):
        """Verifica la libertad de identificación tecnológica."""

        cases = [
            ("ollama", "ollama"),
            ("qwen3:1.7b", "qwen3:1.7b"),
            ("OpenAI", "OpenAI"),
            (" GPT-6 ", "GPT-6"),
            ("custom/model-v2", "custom/model-v2"),
            ("Model_Experimental", "Model_Experimental"),
            ("future.provider:2027", "future.provider:2027"),
            ("Modelo_Experimental_ñ", "Modelo_Experimental_ñ"),
            ("A" * 1024, "A" * 1024),
            ("", None),
            ("   ", None),
            ("\n\t", None),
            (None, None),
            (123, None),
            (10.5, None),
            (True, None),
            (False, None),
            ([], None),
            ({}, None),
        ]

        for value, expected in cases:
            with self.subTest(value=repr(value)):
                self.assertEqual(
                    _validate_identifier(value),
                    expected
                )

    def test_extra_metadata(self):
        """Verifica la selección de extensiones."""

        cases = [
            ({}, {}),
            ({"done": True}, {"done": True}),
            ({"done": False}, {"done": False}),
            ({"done": 1}, {}),
            ({"done": None}, {}),
            (
                {"done_reason": "stop"},
                {"original_finish_reason": "stop"}
            ),
            (
                {"done_reason": "future_status"},
                {"original_finish_reason": "future_status"}
            ),
            (
                {"done_reason": " length "},
                {"original_finish_reason": "length"}
            ),
            ({"done_reason": ""}, {}),
            ({"done_reason": 123}, {}),
            ({"done_reason": "A" * 129}, {}),
            (
                {"done_reason": "A" * 128},
                {"original_finish_reason": "A" * 128}
            ),
            (
                {
                    "done": True,
                    "api_key": "simulated_secret",
                    "password": "simulated_password",
                    "authorization": "simulated_token",
                },
                {"done": True}
            ),
            (
                {
                    "model": "qwen3:1.7b",
                    "total_duration": 1000000000,
                    "custom_data": {"value": 100},
                },
                {}
            ),
            (
                {"done": True, "done_reason": "stop"},
                {
                    "done": True,
                    "original_finish_reason": "stop",
                }
            ),
        ]

        for value, expected in cases:
            with self.subTest(value=repr(value)):
                self.assertEqual(
                    _extract_extra_metadata(value),
                    expected
                )

    def test_extra_independence(self):
        """Verifica la independencia de las extensiones."""

        original = {
            "done": True,
            "done_reason": "stop",
        }

        first = _extract_extra_metadata(original)
        second = _extract_extra_metadata(original)

        self.assertIsNot(first, second)

        first["custom_metric"] = 100

        self.assertNotIn("custom_metric", second)
        self.assertNotIn("custom_metric", original)

    def test_complete_normalization(self):
        """Verifica la normalización completa."""

        raw = {
            "model_provider": "ollama",
            "model": "qwen3:1.7b",
            "total_duration": 10500000000,
            "load_duration": 500000000,
            "prompt_eval_duration": 4000000000,
            "eval_duration": 6000000000,
            "prompt_eval_count": 100,
            "eval_count": 50,
            "done_reason": "stop",
            "done": True,
            "api_key": "simulated_secret",
        }

        metadata = _normalize_metadata(raw)

        expected = LLMMetadata(
            provider="ollama",
            model="qwen3:1.7b",
            total_time_seconds=10.5,
            load_time_seconds=0.5,
            prompt_time_seconds=4.0,
            generation_time_seconds=6.0,
            input_tokens=100,
            output_tokens=50,
            finish_reason="stop",
            extra={
                "done": True,
                "original_finish_reason": "stop",
            }
        )

        self.assertIsInstance(metadata, LLMMetadata)
        self.assertEqual(metadata, expected)
        self.assertNotIn("api_key", metadata.extra)

    def test_alternative_model(self):
        """Verifica el identificador alternativo del modelo."""

        metadata = _normalize_metadata({
            "model": "",
            "model_name": "alternative_model",
        })

        self.assertEqual(
            metadata.model,
            "alternative_model"
        )

    def test_missing_metadata(self):
        """Verifica metadatos ausentes o inválidos."""

        cases = [None, [], 123, "invalid", {}]

        for value in cases:
            with self.subTest(value=repr(value)):
                self.assertEqual(
                    _normalize_metadata(value),
                    LLMMetadata(provider="ollama")
                )

    def test_invalid_metrics(self):
        """Verifica la tolerancia a métricas incorrectas."""

        metadata = _normalize_metadata({
            "total_duration": -100,
            "load_duration": float("inf"),
            "prompt_eval_duration": "invalid",
            "eval_duration": True,
            "prompt_eval_count": -10,
            "eval_count": 10.5,
            "done_reason": "future_status",
        })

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
                self.assertIsNone(
                    getattr(metadata, name)
                )

        self.assertEqual(
            metadata.finish_reason,
            "unknown"
        )

    def test_zero_metrics(self):
        """Verifica la conservación de valores cero."""

        metadata = _normalize_metadata({
            "total_duration": 0,
            "prompt_eval_count": 0,
            "eval_count": 0,
        })

        self.assertEqual(metadata.total_time_seconds, 0.0)
        self.assertEqual(metadata.input_tokens, 0)
        self.assertEqual(metadata.output_tokens, 0)

    def test_truncated_response(self):
        """Verifica la identificación del truncamiento."""

        metadata = _normalize_metadata({
            "done_reason": "length",
            "eval_count": 200,
        })

        self.assertEqual(metadata.finish_reason, "length")
        self.assertEqual(metadata.output_tokens, 200)

    def test_normalized_metadata_independence(self):
        """Verifica la independencia de respuestas normalizadas."""

        raw = {
            "done": True,
            "done_reason": "stop",
        }

        first = _normalize_metadata(raw)
        second = _normalize_metadata(raw)

        self.assertIsNot(first, second)
        self.assertIsNot(first.extra, second.extra)

        first.extra["custom_metric"] = 100

        self.assertNotIn("custom_metric", second.extra)
        self.assertNotIn("custom_metric", raw)

    def test_provider_identity(self):
        """Verifica la identificación basada en el adaptador."""

        metadata = _normalize_metadata({
            "model_provider": "unknown_provider",
        })

        self.assertEqual(metadata.provider, "ollama")


if __name__ == "__main__":
    unittest.main()