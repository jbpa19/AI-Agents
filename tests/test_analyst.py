
import unittest
from unittest.mock import patch
from interfaces.llm_provider import LLMMetadata, LLMResponse
from contextlib import redirect_stdout
from io import StringIO

from agents.analyst import analyze_project


class TestAnalyst(unittest.TestCase):

    def setUp(self):
        self.project_data = (80000, 70000, 75000, 100000)

    def test_valid_response(self):
        """Verifica la aceptación de una respuesta válida."""

        valid_response = (
            "El desempeño de costos es desfavorable.\n"
            "El progreso es inferior al planificado.\n"
            "Se recomienda investigar las desviaciones.\n"
            "No hay información suficiente para identificar sus causas."
        )

        with patch("agents.analyst.llm") as mock_llm:
            mock_llm.invoke.return_value = LLMResponse(
                content=valid_response
            )

            with redirect_stdout(StringIO()):
                result = analyze_project(*self.project_data)

        self.assertIn(valid_response, result)
        self.assertIn("CONCLUSIONES OBJETIVAS (PYTHON)", result)
        self.assertNotIn("ANÁLISIS CUALITATIVO RECHAZADO", result)

        mock_llm.invoke.assert_called_once()

    def test_invalid_response(self):
        """Verifica el rechazo y la protección de respuestas inválidas."""

        invalid_response = (
            "El CPI es 0.50 y existe un retraso de 30 días."
        )

        output = StringIO()

        with patch("agents.analyst.llm") as mock_llm:
            mock_llm.invoke.return_value = LLMResponse(
                content=invalid_response
            )

            with redirect_stdout(output):
                result = analyze_project(*self.project_data)

        self.assertIn("ANÁLISIS CUALITATIVO RECHAZADO", result)
        self.assertIn("CONCLUSIONES OBJETIVAS (PYTHON)", result)
        self.assertNotIn(invalid_response, result)
        self.assertNotIn(invalid_response, output.getvalue())

        mock_llm.invoke.assert_called_once()

    def test_llm_failure(self):
        """Verifica la conservación del informe ante un fallo del LLM."""

        with patch("agents.analyst.llm") as mock_llm:
            mock_llm.invoke.side_effect = ConnectionError(
                "Fallo simulado"
            )

            with redirect_stdout(StringIO()):
                result = analyze_project(*self.project_data)

        self.assertIn("CONCLUSIONES OBJETIVAS (PYTHON)", result)
        self.assertIn("ANÁLISIS CUALITATIVO NO DISPONIBLE", result)
        self.assertIn(
            "Se conserva el informe objetivo generado por Python.",
            result
        )
        self.assertNotIn("Fallo simulado", result)

        mock_llm.invoke.assert_called_once()

    def test_empty_response(self):
        """Verifica el rechazo de respuestas vacías."""

        empty_responses = ["", "   ", "\n\t"]

        for content in empty_responses:
            with self.subTest(content=repr(content)):
                with patch("agents.analyst.llm") as mock_llm:
                    mock_llm.invoke.return_value = LLMResponse(
                        content=content
                    )

                    with redirect_stdout(StringIO()):
                        result = analyze_project(*self.project_data)

                self.assertIn(
                    "ANÁLISIS CUALITATIVO RECHAZADO",
                    result
                )

                self.assertIn(
                    "La respuesta está vacía",
                    result
                )

                self.assertIn(
                    "CONCLUSIONES OBJETIVAS (PYTHON)",
                    result
                )

                mock_llm.invoke.assert_called_once()

    def test_invalid_response_type(self):
        """Verifica el rechazo de tipos de contenido inválidos."""

        invalid_responses = [None, 123, [], {}, True]

        for content in invalid_responses:
            with self.subTest(content=repr(content)):
                with patch("agents.analyst.llm") as mock_llm:
                    mock_llm.invoke.return_value = LLMResponse(
                        content=content
                    )

                    with redirect_stdout(StringIO()):
                        result = analyze_project(*self.project_data)

                self.assertIn(
                    "ANÁLISIS CUALITATIVO RECHAZADO",
                    result
                )

                self.assertIn(
                    "La respuesta no contiene texto válido.",
                    result
                )

                self.assertIn(
                    "CONCLUSIONES OBJETIVAS (PYTHON)",
                    result
                )

                mock_llm.invoke.assert_called_once()

    def test_truncated_response(self):
        """Verifica el rechazo de respuestas truncadas."""

        truncated_response = (
            "Se recomienda investigar las desviaciones y"
        )

        with patch("agents.analyst.llm") as mock_llm:
            mock_llm.invoke.return_value = LLMResponse(
                content=truncated_response,
                metadata=LLMMetadata(
                    finish_reason="length",
                    output_tokens=200
                )
            )
            with redirect_stdout(StringIO()):
                result = analyze_project(*self.project_data)

        self.assertIn(
            "ANÁLISIS CUALITATIVO RECHAZADO",
            result
        )

        self.assertIn(
            "La respuesta fue truncada",
            result
        )

        self.assertIn(
            "CONCLUSIONES OBJETIVAS (PYTHON)",
            result
        )

        self.assertIn(
            "Se conserva el informe objetivo generado por Python.",
            result
        )

        self.assertNotIn(truncated_response, result)

        mock_llm.invoke.assert_called_once()

    def test_temporal_terms(self):
        """Verifica el rechazo de términos temporales."""
        from agents.analyst import validate_qualitative_analysis

        terms = [
            "plazo",
            "plazos",
            "retraso",
            "retrasos",
            "adelanto",
            "adelantos",
            "duración",
            "duraciones"
        ]

        for term in terms:
            with self.subTest(term=term):
                is_valid, errors = validate_qualitative_analysis(term)

                self.assertFalse(is_valid)
                self.assertTrue(errors)

if __name__ == "__main__":
    unittest.main()
