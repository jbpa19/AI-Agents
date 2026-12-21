"""
Contrato común para los mecanismos de validación.

Permite desacoplar la lógica de validación de los agentes,
modelos, herramientas y proveedores tecnológicos.

El contrato no concede permisos ni autoriza operaciones.
"""

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class ValidationStatus(str, Enum):
    """Estados normalizados de validación."""

    VALID = "valid"
    WARNING = "warning"
    INVALID = "invalid"
    INDETERMINATE = "indeterminate"


@dataclass
class ValidationContext:
    """
    Contexto necesario para realizar una validación.

    Permite proporcionar información y criterios sin
    depender de la implementación interna de un agente.

    Los datos del contexto no constituyen autorizaciones
    ni deben considerarse automáticamente confiables.
    """

    task_id: str | None = None
    agent_id: str | None = None
    task_type: str | None = None

    criteria: dict[str, Any] = field(
        default_factory=dict
    )

    reference_data: dict[str, Any] = field(
        default_factory=dict
    )

    metadata: dict[str, Any] = field(
        default_factory=dict
    )


@dataclass
class ValidationResult:
    """
    Resultado estructurado de un mecanismo de validación.

    Representa el resultado de los criterios evaluados,
    no una autorización para ejecutar operaciones.
    """

    status: ValidationStatus = (
        ValidationStatus.INDETERMINATE
    )

    validator: str | None = None

    errors: list[str] = field(
        default_factory=list
    )

    warnings: list[str] = field(
        default_factory=list
    )

    evidence: list[dict[str, Any]] = field(
        default_factory=list
    )

    metadata: dict[str, Any] = field(
        default_factory=dict
    )


class Validator(ABC):
    """
    Interfaz abstracta común para los validadores.

    Permite implementar mecanismos deterministas,
    semánticos, contextuales, estructurales y de seguridad.
    """

    @abstractmethod
    def validate(
        self,
        content: Any,
        context: ValidationContext | None = None
    ) -> ValidationResult:
        """
        Evalúa un contenido según los criterios aplicables.

        Devuelve un resultado estructurado de validación.

        No concede permisos ni autoriza la ejecución
        de operaciones.
        """

        raise NotImplementedError