import unittest

from interfaces.validator import (
    ValidationStatus,
    ValidationContext,
    ValidationResult,
    Validator,
)


class SampleValidator(Validator):

    def validate(self, content, context=None):
        return ValidationResult(
            status=(
                ValidationStatus.VALID
                if content is not None
                else ValidationStatus.INVALID
            ),
            validator="sample",
        )


class TestValidationStatus(unittest.TestCase):

    def test_four_states(self):
        self.assertEqual(len(ValidationStatus), 4)

    def test_status_values(self):
        self.assertEqual(
            {status.value for status in ValidationStatus},
            {"valid", "warning", "invalid", "indeterminate"},
        )


class TestValidationContext(unittest.TestCase):

    def test_default_identifiers(self):
        context = ValidationContext()
        self.assertIsNone(context.task_id)
        self.assertIsNone(context.agent_id)
        self.assertIsNone(context.task_type)

    def test_default_collections(self):
        context = ValidationContext()
        self.assertEqual(context.criteria, {})
        self.assertEqual(context.reference_data, {})
        self.assertEqual(context.metadata, {})

    def test_independent_instances(self):
        first = ValidationContext()
        second = ValidationContext()

        for field in ("criteria", "reference_data", "metadata"):
            getattr(first, field)["test"] = True
            self.assertEqual(getattr(second, field), {})

    def test_extended_context(self):
        context = ValidationContext(
            task_id="task_test",
            agent_id="agent_test",
            task_type="analysis",
            criteria={"max_words": 40},
            reference_data={"cost": 100},
            metadata={"local": True},
        )

        self.assertEqual(context.task_id, "task_test")
        self.assertEqual(context.agent_id, "agent_test")
        self.assertEqual(context.task_type, "analysis")
        self.assertEqual(context.criteria["max_words"], 40)
        self.assertEqual(context.reference_data["cost"], 100)
        self.assertTrue(context.metadata["local"])


class TestValidationResult(unittest.TestCase):

    def test_default_status(self):
        self.assertEqual(
            ValidationResult().status,
            ValidationStatus.INDETERMINATE,
        )

    def test_default_validator(self):
        self.assertIsNone(ValidationResult().validator)

    def test_default_collections(self):
        result = ValidationResult()
        self.assertEqual(result.errors, [])
        self.assertEqual(result.warnings, [])
        self.assertEqual(result.evidence, [])
        self.assertEqual(result.metadata, {})

    def test_independent_instances(self):
        first = ValidationResult()
        second = ValidationResult()

        first.errors.append("error")
        first.warnings.append("warning")
        first.evidence.append({"test": True})
        first.metadata["test"] = True

        self.assertEqual(second.errors, [])
        self.assertEqual(second.warnings, [])
        self.assertEqual(second.evidence, [])
        self.assertEqual(second.metadata, {})

    def test_extended_result(self):
        result = ValidationResult(
            status=ValidationStatus.WARNING,
            validator="sample",
            warnings=["Review required"],
            evidence=[{"rule": "sample_rule"}],
            metadata={"version": 1},
        )

        self.assertEqual(result.status, ValidationStatus.WARNING)
        self.assertEqual(result.validator, "sample")
        self.assertEqual(result.warnings, ["Review required"])
        self.assertEqual(result.evidence[0]["rule"], "sample_rule")
        self.assertEqual(result.metadata["version"], 1)


class TestValidatorInterface(unittest.TestCase):

    def test_abstract_interface(self):
        with self.assertRaises(TypeError):
            Validator()

    def test_incomplete_implementation(self):
        class IncompleteValidator(Validator):
            pass

        with self.assertRaises(TypeError):
            IncompleteValidator()

    def test_concrete_implementation(self):
        validator = SampleValidator()
        self.assertIsInstance(validator, Validator)

        result = validator.validate("content")

        self.assertIsInstance(result, ValidationResult)
        self.assertEqual(result.status, ValidationStatus.VALID)

    def test_multiple_content_types(self):
        validator = SampleValidator()

        for content in ("text", 123, [], {}, None):
            with self.subTest(content=repr(content)):
                result = validator.validate(
                    content,
                    ValidationContext()
                )

                expected = (
                    ValidationStatus.INVALID
                    if content is None
                    else ValidationStatus.VALID
                )

                self.assertEqual(result.status, expected)


if __name__ == "__main__":
    unittest.main()
