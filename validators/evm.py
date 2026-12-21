"""
Validación determinista del análisis cualitativo EVM.
"""

import re

from interfaces.validator import (
    Validator,
    ValidationContext,
    ValidationResult,
    ValidationStatus,
)


def _validate_rules(text: str) -> tuple:
    """
    Valida el análisis cualitativo generado por el LLM.

    Detecta cifras, referencias directas a indicadores
    y afirmaciones temporales que no deben aparecer
    en el análisis cualitativo.
    """

    errors = []
    # Validación del tipo de contenido
    if not isinstance(text, str):
        errors.append(
            "La respuesta no contiene texto válido."
        )
        return False, errors

    # Validación de contenido vacío
    if not text.strip():
        errors.append(
            "La respuesta está vacía o contiene "
            "únicamente espacios en blanco."
        )
        return False, errors

    # 1. Detectar cifras generadas por el modelo
    if re.search(r"\d", text):
        errors.append(
            "El análisis contiene cifras que deben proceder de Python."
        )

    # 2. Detectar referencias directas a indicadores EVM
    indicators = (
        r"\b(PV|EV|AC|BAC|CV|CPI|SV|SPI|EAC|ETC|VAC)\b"
    )

    if re.search(indicators, text, re.IGNORECASE):
        errors.append(
            "El análisis repite indicadores EVM."
        )

    # 3. Detectar afirmaciones temporales no verificadas
    temporal_terms = (
        r"\b(d[ií]as?|semanas?|meses?|retrasos?|adelantos?|"
        r"plazos?|duraci[oó]n|duraciones|tiempo restante|"
        r"fechas? de finalizaci[oó]n)\b"
    )

    if re.search(temporal_terms, text, re.IGNORECASE):
        errors.append(
            "El análisis contiene afirmaciones temporales "
            "que requieren datos adicionales."
        )

    return len(errors) == 0, errors


class EVMQualitativeValidator(Validator):
    """Valida las restricciones del análisis cualitativo EVM."""

    def validate(
        self,
        content: object,
        context: ValidationContext | None = None
    ) -> ValidationResult:

        valid, errors = _validate_rules(content)

        return ValidationResult(
            status=(
                ValidationStatus.VALID
                if valid
                else ValidationStatus.INVALID
            ),
            validator="evm_qualitative",
            errors=errors,
        )
