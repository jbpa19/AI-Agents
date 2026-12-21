"""
Pruebas de integración de metadatos del agente analista.

Verifican el consumo del contrato híbrido LLMMetadata,
la independencia tecnológica, las métricas y los estados
de finalización sin ejecutar inferencias reales.
"""

import unittest
from unittest.mock import patch
from contextlib import redirect_stdout
from io import StringIO

from interfaces.llm_provider import LLMMetadata, LLMResponse
from agents.analyst import analyze_project


class TestAnalystMetadata(unittest.TestCase):

    def setUp(self):
        self.project_data = (80000, 70000, 75000, 100000)

        self.valid_content = (
            "El desempeño de costos es desfavorable.\n"
            "Se recomienda investigar las desviaciones.\n"
            "Es necesario conocer sus posibles causas."
        )

    def _run_analysis(self, metadata, content=None):
        """Ejecuta el analista con una respuesta simulada."""

        if content is None:
            content = self.valid_content

        output = StringIO()

        with patch("agents.analyst.llm") as mock_llm:

            mock_llm.invoke.return_value = LLMResponse(
                content=content,
                metadata=metadata
            )

            with redirect_stdout(output):
                result = analyze_project(*self.project_data)

            mock_llm.invoke.assert_called_once()

        self.assertIn(
            "CONCLUSIONES OBJETIVAS (PYTHON)",
            result
        )

        return result, output.getvalue()

    def test_alternative_provider(self):
        """Verifica la independencia tecnológica."""

        metadata = LLMMetadata(
            provider="alternative_provider",
            model="experimental_model",
            finish_reason="stop",
            extra={
                "custom_capability": True
            }
        )

        result, output = self._run_analysis(metadata)

        self.assertIn(
            "Proveedor: alternative_provider",
            output
        )

        self.assertIn(
            "Modelo: experimental_model",
            output
        )

        self.assertIn(self.valid_content, result)
        self.assertNotIn("[ADVERTENCIA]", output)
        self.assertNotIn("custom_capability", output)

    def test_complete_metrics(self):
        """Verifica la presentación de métricas completas."""

        metadata = LLMMetadata(
            provider="test_provider",
            model="test_model",
            total_time_seconds=10.5,
            load_time_seconds=0.5,
            prompt_time_seconds=4.0,
            generation_time_seconds=6.0,
            input_tokens=100,
            output_tokens=60,
            finish_reason="stop"
        )

        result, output = self._run_analysis(metadata)

        expected_metrics = [
            "Tiempo total: 10.500 s",
            "Tiempo de carga: 0.500 s",
            "Procesamiento del prompt: 4.000 s",
            "Tiempo de generación: 6.000 s",
            "Tokens del prompt: 100",
            "Tokens generados: 60",
            "Velocidad: 10.00 tokens/s",
            "Motivo de finalización: stop",
        ]

        for metric in expected_metrics:
            with self.subTest(metric=metric):
                self.assertIn(metric, output)

        self.assertIn(self.valid_content, result)

    def test_missing_metrics(self):
        """Verifica el tratamiento de métricas ausentes."""

        metadata = LLMMetadata()

        result, output = self._run_analysis(metadata)

        expected_metrics = [
            "Proveedor: No disponible",
            "Modelo: No disponible",
            "Tiempo total: No disponible",
            "Tiempo de carga: No disponible",
            "Procesamiento del prompt: No disponible",
            "Tiempo de generación: No disponible",
            "Tokens del prompt: No disponible",
            "Tokens generados: No disponible",
            "Velocidad: No disponible",
            "Motivo de finalización: No disponible",
        ]

        for metric in expected_metrics:
            with self.subTest(metric=metric):
                self.assertIn(metric, output)

        self.assertIn("[ADVERTENCIA]", output)
        self.assertIn(self.valid_content, result)

    def test_zero_metrics(self):
        """Verifica la conservación de valores cero."""

        metadata = LLMMetadata(
            total_time_seconds=0.0,
            load_time_seconds=0.0,
            prompt_time_seconds=0.0,
            generation_time_seconds=0.0,
            input_tokens=0,
            output_tokens=0,
            finish_reason="stop"
        )

        result, output = self._run_analysis(metadata)

        expected_metrics = [
            "Tiempo total: 0.000 s",
            "Tiempo de carga: 0.000 s",
            "Procesamiento del prompt: 0.000 s",
            "Tiempo de generación: 0.000 s",
            "Tokens del prompt: 0",
            "Tokens generados: 0",
            "Velocidad: No disponible",
        ]

        for metric in expected_metrics:
            with self.subTest(metric=metric):
                self.assertIn(metric, output)

        self.assertIn(self.valid_content, result)

    def test_zero_generation_speed(self):
        """Verifica una velocidad válida de cero tokens."""

        metadata = LLMMetadata(
            generation_time_seconds=2.0,
            output_tokens=0,
            finish_reason="stop"
        )

        result, output = self._run_analysis(metadata)

        self.assertIn("Velocidad: 0.00 tokens/s", output)
        self.assertIn(self.valid_content, result)

    def test_partial_speed_metrics(self):
        """Verifica métricas insuficientes de velocidad."""

        cases = [
            (None, 50),
            (5.0, None),
            (0.0, 50),
        ]

        for generation_time, output_tokens in cases:

            with self.subTest(
                generation_time=generation_time,
                output_tokens=output_tokens
            ):

                metadata = LLMMetadata(
                    generation_time_seconds=generation_time,
                    output_tokens=output_tokens,
                    finish_reason="stop"
                )

                result, output = self._run_analysis(metadata)

                self.assertIn(
                    "Velocidad: No disponible",
                    output
                )

                self.assertIn(self.valid_content, result)

    def test_extreme_generation_speed(self):
        """Verifica el control de velocidades extremas."""

        cases = [
            (1e-308, 1000),
            (1.0, 10**400),
        ]

        for generation_time, output_tokens in cases:

            with self.subTest(
                generation_time=generation_time,
                output_tokens=output_tokens
            ):

                metadata = LLMMetadata(
                    generation_time_seconds=generation_time,
                    output_tokens=output_tokens,
                    finish_reason="stop"
                )

                result, output = self._run_analysis(metadata)

                self.assertIn(
                    "Velocidad: No disponible",
                    output
                )

                self.assertIn(self.valid_content, result)

    def test_normal_completion(self):
        """Verifica una finalización normal."""

        metadata = LLMMetadata(
            finish_reason="stop"
        )

        result, output = self._run_analysis(metadata)

        self.assertIn(self.valid_content, result)
        self.assertNotIn("[ADVERTENCIA]", output)

        self.assertNotIn(
            "ANÁLISIS CUALITATIVO RECHAZADO",
            result
        )

    def test_incomplete_completion(self):
        """Verifica estados incompatibles con un informe final."""

        cases = [
            ("length", "La respuesta fue truncada"),
            ("tool_calls", "ejecución de herramientas"),
            ("content_filter", "filtro de contenido"),
            ("error", "El proveedor informó un error"),
        ]

        for reason, expected_error in cases:

            with self.subTest(reason=reason):

                metadata = LLMMetadata(
                    finish_reason=reason
                )

                result, output = self._run_analysis(metadata)

                self.assertIn(
                    "ANÁLISIS CUALITATIVO RECHAZADO",
                    result
                )

                self.assertIn(expected_error, result)

                self.assertIn(
                    "Se conserva el informe objetivo generado por Python.",
                    result
                )

                self.assertNotIn(self.valid_content, result)

    def test_unknown_completion(self):
        """Verifica finalizaciones no confirmadas."""

        reasons = [
            None,
            "unknown",
            "future_status",
        ]

        for reason in reasons:

            with self.subTest(reason=reason):

                metadata = LLMMetadata(
                    finish_reason=reason
                )

                result, output = self._run_analysis(metadata)

                self.assertIn(
                    "[ADVERTENCIA] No se pudo confirmar "
                    "la finalización normal del LLM.",
                    output
                )

                self.assertIn(self.valid_content, result)

    def test_unknown_completion_invalid_content(self):
        """Verifica que una advertencia no omita la validación."""

        metadata = LLMMetadata(
            finish_reason="unknown"
        )

        invalid_content = "El CPI es 0.50."

        result, output = self._run_analysis(
            metadata,
            content=invalid_content
        )

        self.assertIn("[ADVERTENCIA]", output)

        self.assertIn(
            "ANÁLISIS CUALITATIVO RECHAZADO",
            result
        )

        self.assertNotIn(invalid_content, result)
        self.assertNotIn(invalid_content, output)


if __name__ == "__main__":
    unittest.main()