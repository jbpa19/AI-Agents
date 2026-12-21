import unittest

from interfaces.llm_provider import LLMMetadata, LLMResponse
from interfaces.validator import ValidationStatus
from validators.evm import EVMQualitativeValidator
from validators.llm_integrity import LLMIntegrityValidator


class TestEVMQualitativeValidator(unittest.TestCase):

    def setUp(self):
        self.validator = EVMQualitativeValidator()

    def test_valid_text(self):
        result = self.validator.validate(
            "Se recomienda investigar las desviaciones."
        )
        self.assertEqual(result.status, ValidationStatus.VALID)
        self.assertEqual(result.errors, [])

    def test_invalid_type(self):
        for content in (None, 123, True, [], {}):
            with self.subTest(content=repr(content)):
                result = self.validator.validate(content)
                self.assertEqual(
                    result.status, ValidationStatus.INVALID
                )
                self.assertTrue(result.errors)

    def test_empty_content(self):
        for content in ("", " ", "\n\t"):
            with self.subTest(content=repr(content)):
                result = self.validator.validate(content)
                self.assertEqual(
                    result.status, ValidationStatus.INVALID
                )

    def test_numeric_content(self):
        result = self.validator.validate("Costo de 500.")
        self.assertEqual(result.status, ValidationStatus.INVALID)

    def test_evm_indicators(self):
        for term in (
            "PV", "EV", "AC", "BAC", "CV", "CPI",
            "SV", "SPI", "EAC", "ETC", "VAC"
        ):
            with self.subTest(term=term):
                result = self.validator.validate(term)
                self.assertEqual(
                    result.status, ValidationStatus.INVALID
                )

    def test_temporal_claims(self):
        for term in (
            "días", "semanas", "meses",
            "retrasos", "plazos", "duración"
        ):
            with self.subTest(term=term):
                result = self.validator.validate(term)
                self.assertEqual(
                    result.status, ValidationStatus.INVALID
                )

    def test_multiple_errors(self):
        result = self.validator.validate(
            "El CPI muestra un retraso de 30 días."
        )
        self.assertEqual(result.status, ValidationStatus.INVALID)
        self.assertEqual(len(result.errors), 3)


class TestLLMIntegrityValidator(unittest.TestCase):

    def setUp(self):
        self.validator = LLMIntegrityValidator()

    def response(self, reason):
        return LLMResponse(
            content="Test response",
            metadata=LLMMetadata(finish_reason=reason),
        )

    def test_normal_completion(self):
        result = self.validator.validate(self.response("stop"))
        self.assertEqual(result.status, ValidationStatus.VALID)

    def test_incomplete_responses(self):
        for reason in (
            "length", "tool_calls", "content_filter", "error"
        ):
            with self.subTest(reason=reason):
                result = self.validator.validate(
                    self.response(reason)
                )
                self.assertEqual(
                    result.status, ValidationStatus.INVALID
                )
                self.assertTrue(result.errors)

    def test_unknown_completion(self):
        for reason in (None, "unknown", "future_status"):
            with self.subTest(reason=reason):
                result = self.validator.validate(
                    self.response(reason)
                )
                self.assertEqual(
                    result.status, ValidationStatus.WARNING
                )
                self.assertTrue(result.warnings)

    def test_invalid_response_type(self):
        for content in (None, "text", {}, 123):
            with self.subTest(content=repr(content)):
                result = self.validator.validate(content)
                self.assertEqual(
                    result.status, ValidationStatus.INVALID
                )

    def test_invalid_finish_reason_type(self):
        for reason in (123, [], {}, True):
            with self.subTest(reason=repr(reason)):
                result = self.validator.validate(
                    self.response(reason)
                )
                self.assertEqual(
                    result.status,
                    ValidationStatus.INDETERMINATE
                )


if __name__ == "__main__":
    unittest.main()
