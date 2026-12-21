"""
Contrato común para los proveedores de modelos LLM.

Permite desacoplar la lógica de los agentes
de las implementaciones específicas de cada proveedor.
"""

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any

@dataclass
class LLMMetadata:
    """
    Contrato híbrido de metadatos para proveedores LLM.

    Estandariza las métricas comunes y permite incorporar
    información adicional específica de cada proveedor.
    """

    # Identificación tecnológica
    provider: str | None = None
    model: str | None = None

    # Métricas temporales en segundos
    total_time_seconds: float | None = None
    load_time_seconds: float | None = None
    prompt_time_seconds: float | None = None
    generation_time_seconds: float | None = None

    # Métricas de consumo
    input_tokens: int | None = None
    output_tokens: int | None = None

    # Estado de finalización
    finish_reason: str | None = None

    # Extensiones específicas del proveedor
    extra: dict[str, Any] = field(default_factory=dict)
@dataclass
class LLMResponse:
    """Respuesta común de un proveedor LLM."""

    content: str
    metadata: LLMMetadata = field(default_factory=LLMMetadata)

class LLMProvider(ABC):
    """Interfaz abstracta para proveedores LLM."""

    @abstractmethod
    def invoke(self, prompt: str) -> LLMResponse:
        """
        Procesa una solicitud y devuelve una respuesta
        mediante el contrato común del sistema.
        """
        raise NotImplementedError