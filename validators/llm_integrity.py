"""
Validación de integridad de respuestas LLM.
"""

from interfaces.llm_provider import LLMResponse
from interfaces.validator import (
    Validator,
    ValidationContext,
    ValidationResult,
    ValidationStatus,
)


class LLMIntegrityValidator(Validator):
    """Evalúa el estado de finalización de una respuesta LLM."""

    def validate(
        self,
        content: object,
        context: ValidationContext | None = None
    ) -> ValidationResult:

        result = ValidationResult(
            validator="llm_integrity"
        )

        if not isinstance(content, LLMResponse):
            result.status = ValidationStatus.INVALID
            result.errors.append(
                "La respuesta no cumple el contrato LLM."
            )
            return result

        reason = content.metadata.finish_reason

        finish_errors = {
            "length": (
                "La respuesta fue truncada al alcanzar "
                "el límite de generación de tokens."
            ),
            "tool_calls": (
                "La respuesta requiere una ejecución de "
                "herramientas antes de finalizar el análisis."
            ),
            "content_filter": (
                "La respuesta fue restringida por "
                "un filtro de contenido."
            ),
            "error": (
                "El proveedor informó un error "
                "durante la generación."
            ),
        }

        if reason is not None and not isinstance(reason, str):
            result.status = ValidationStatus.INDETERMINATE
            result.errors.append(
                "El estado de finalización no es válido."
            )

        elif reason in finish_errors:
            result.status = ValidationStatus.INVALID
            result.errors.append(finish_errors[reason])

        elif reason == "stop":
            result.status = ValidationStatus.VALID

        else:
            result.status = ValidationStatus.WARNING
            result.warnings.append(
                "No se pudo confirmar "
                "la finalización normal del LLM."
            )

        return result
