"""
Implementación del proveedor LLM para Ollama.

Encapsula la dependencia de LangChain y Ollama,
manteniendo un contrato común con los agentes.
"""

import math
from collections.abc import Mapping

from langchain_ollama import ChatOllama

from interfaces.llm_provider import (
    LLMMetadata,
    LLMProvider,
    LLMResponse,
)

def _nanoseconds_to_seconds(value: object) -> float | None:
    """
    Convierte nanosegundos a segundos.

    Devuelve None cuando el valor está ausente,
    es inválido, negativo o no finito.
    """

    if isinstance(value, bool):
        return None

    if not isinstance(value, (int, float)):
        return None

    if value < 0:
        return None

    try:
        seconds = value / 1_000_000_000
    except OverflowError:
        return None

    if not math.isfinite(seconds):
        return None

    return seconds


def _validate_token_count(value: object) -> int | None:
    """
    Valida una métrica de consumo de tokens.

    Acepta únicamente números enteros no negativos.
    Devuelve None cuando el valor es inválido
    o no está disponible.
    """

    if isinstance(value, bool):
        return None

    if not isinstance(value, int):
        return None

    if value < 0:
        return None

    return value

def _normalize_finish_reason(value: object) -> str | None:
    """
    Normaliza el motivo de finalización de Ollama.

    Distingue entre finalización normal, truncamiento,
    estados desconocidos e información no disponible.
    """

    if value is None:
        return None

    if not isinstance(value, str):
        return "unknown"

    reason = value.strip().lower()

    if not reason:
        return None

    mapping = {
        "stop": "stop",
        "length": "length",
    }

    return mapping.get(reason, "unknown")

def _validate_identifier(value: object) -> str | None:
    """
    Valida un identificador tecnológico.

    Conserva identificadores de texto no vacíos
    sin imponer formatos específicos de fabricantes.
    """

    if not isinstance(value, str):
        return None

    identifier = value.strip()

    if not identifier:
        return None

    return identifier

def _extract_extra_metadata(metadata: Mapping) -> dict:
    """
    Extrae información adicional pertinente de Ollama.

    Conserva extensiones reconocidas sin copiar
    indiscriminadamente los metadatos originales.
    """

    extra = {}

    done = metadata.get("done")

    if isinstance(done, bool):
        extra["done"] = done

    reason = metadata.get("done_reason")

    if isinstance(reason, str):
        reason = reason.strip()

        if reason and len(reason) <= 128:
            extra["original_finish_reason"] = reason

    return extra


def _normalize_metadata(raw_metadata: object) -> LLMMetadata:
    """
    Transforma los metadatos de Ollama en el
    contrato híbrido común del sistema.

    Tolera información ausente o incorrecta
    sin descartar el contenido de la respuesta.
    """

    if not isinstance(raw_metadata, Mapping):
        raw_metadata = {}

    return LLMMetadata(
        provider="ollama",

        model=(
            _validate_identifier(raw_metadata.get("model"))
            or _validate_identifier(
                raw_metadata.get("model_name")
            )
        ),

        total_time_seconds=_nanoseconds_to_seconds(
            raw_metadata.get("total_duration")
        ),

        load_time_seconds=_nanoseconds_to_seconds(
            raw_metadata.get("load_duration")
        ),

        prompt_time_seconds=_nanoseconds_to_seconds(
            raw_metadata.get("prompt_eval_duration")
        ),

        generation_time_seconds=_nanoseconds_to_seconds(
            raw_metadata.get("eval_duration")
        ),

        input_tokens=_validate_token_count(
            raw_metadata.get("prompt_eval_count")
        ),

        output_tokens=_validate_token_count(
            raw_metadata.get("eval_count")
        ),

        finish_reason=_normalize_finish_reason(
            raw_metadata.get("done_reason")
        ),

        extra=_extract_extra_metadata(raw_metadata),
    )

class OllamaProvider(LLMProvider):
    """Adaptador del proveedor local Ollama."""

    def __init__(self, config: dict):

        self._client = ChatOllama(
            model=config["model"],
            temperature=config["temperature"],
            reasoning=config["reasoning"],
            num_predict=config["num_predict"],
            keep_alive=config["keep_alive"]
        )

    def invoke(self, prompt: str) -> LLMResponse:
        """Ejecuta una solicitud mediante Ollama."""

        response = self._client.invoke(prompt)

        raw_metadata = getattr(
            response,
            "response_metadata",
            None
        )

        metadata = _normalize_metadata(raw_metadata)

        return LLMResponse(
            content=response.content,
            metadata=metadata
        )
