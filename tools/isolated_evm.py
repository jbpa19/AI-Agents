"""Trusted broker for a fresh deterministic EVM subprocess on Linux."""
import json
import math
import os
from pathlib import Path
import subprocess
import sys
import tempfile

WORKER = Path(__file__).resolve().with_name("evm_worker.py")
MAX_REQUEST_BYTES = 1024
MAX_RESPONSE_BYTES = 16384
WALL_TIMEOUT_SECONDS = 5
_NUMERIC = {"PV", "EV", "AC", "BAC", "CV", "CPI", "SV", "SPI", "EAC", "ETC", "VAC"}
_TEXT = {"cost_status", "schedule_status", "EAC_assumption"}
_STATUSES = {"Favorable", "Desfavorable", "En línea con el plan"}
_ASSUMPTION = ("Se supone que el rendimiento de costos actual "
               "continuará durante el resto del proyecto.")


class WorkerUnavailableError(RuntimeError):
    """The isolated calculation could not complete safely."""


def _request(values):
    for name, value in zip(("PV", "EV", "AC", "BAC"), values):
        if type(value) not in (int, float, str, bool, type(None)):
            raise ValueError(f"{name} debe ser un número válido.")
        if type(value) is str and len(value) > 128:
            raise ValueError(f"{name} supera la longitud permitida.")
        if type(value) is int and value.bit_length() > 1024:
            raise ValueError(f"{name} supera el tamaño permitido.")
        if type(value) is float and not math.isfinite(value):
            raise ValueError(f"{name} debe ser un número finito.")
    raw = json.dumps({"version": 1, "values": values}, allow_nan=False).encode("utf-8")
    if len(raw) > MAX_REQUEST_BYTES:
        raise ValueError("Los datos EVM superan el tamaño permitido.")
    return raw


def _decode(raw):
    try:
        if len(raw) > MAX_RESPONSE_BYTES:
            raise ValueError
        response = json.loads(raw)
        if (type(response) is not dict or type(response.get("version")) is not int
                or response["version"] != 1 or type(response.get("pid")) is not int
                or response["pid"] <= 0 or response["pid"] == os.getpid()):
            raise ValueError
        if set(response) == {"version", "pid", "error"} and response["error"] == "invalid_input":
            return None
        if set(response) != {"version", "pid", "result"}:
            raise ValueError
        result = response["result"]
        if type(result) is not dict or set(result) != _NUMERIC | _TEXT:
            raise ValueError
        if any(type(result[k]) not in (int, float) or not math.isfinite(result[k]) for k in _NUMERIC):
            raise ValueError
        if (result["cost_status"] not in _STATUSES
                or result["schedule_status"] not in _STATUSES
                or result["EAC_assumption"] != _ASSUMPTION):
            raise ValueError
        return result
    except (ValueError, TypeError, OverflowError, UnicodeError):
        raise WorkerUnavailableError("Respuesta del trabajador EVM inválida.") from None


def calculate_evm_isolated(planned_value, earned_value, actual_cost, budget_at_completion):
    """Run only the fixed EVM task, without passing model data or secrets.

    Failure is closed: no in-process fallback. The existing LLM remains
    in the caller; only the EVM calculation phase is syscall-confined.
    """
    raw = _request([planned_value, earned_value, actual_cost, budget_at_completion])
    if sys.platform != "linux":
        raise WorkerUnavailableError("El trabajador EVM requiere Linux.")
    try:
        with tempfile.TemporaryDirectory(prefix="ai-agents-evm-") as directory:
            # A regular temporary output file lets RLIMIT_FSIZE bound output.
            with tempfile.TemporaryFile(dir=directory) as out:
                completed = subprocess.run(
                    [sys.executable, "-I", "-S", "-B", str(WORKER)],
                    input=raw, stdout=out, stderr=subprocess.DEVNULL,
                    cwd=directory, env={"LANG": "C.UTF-8"}, close_fds=True,
                    shell=False, start_new_session=True,
                    timeout=WALL_TIMEOUT_SECONDS, check=False,
                )
                if completed.returncode != 0:
                    raise WorkerUnavailableError("El trabajador EVM no completó la tarea (compruebe Linux y libseccomp2).")
                out.seek(0)
                result = _decode(out.read(MAX_RESPONSE_BYTES + 1))
    except subprocess.TimeoutExpired:
        raise WorkerUnavailableError("Tiempo límite del trabajador EVM excedido.") from None
    except OSError:
        raise WorkerUnavailableError("No se pudo iniciar el trabajador EVM.") from None
    if result is None:
        raise ValueError("Los datos EVM no son válidos.")
    return result
