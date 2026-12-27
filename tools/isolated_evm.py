"""Trusted broker for a fresh deterministic EVM subprocess on Linux."""
import math
import os
from pathlib import Path
import subprocess
import secrets
import sys
import tempfile

from tools import evm_ipc as ipc

WORKER = Path(__file__).resolve().with_name("evm_worker.py")
MAX_REQUEST_BYTES = ipc.MAX_REQUEST_BYTES
MAX_RESPONSE_BYTES = ipc.MAX_RESPONSE_BYTES
WALL_TIMEOUT_SECONDS = 5
_NUMERIC = {"PV", "EV", "AC", "BAC", "CV", "CPI", "SV", "SPI", "EAC", "ETC", "VAC"}
_TEXT = {"cost_status", "schedule_status", "EAC_assumption"}
_STATUSES = {"Favorable", "Desfavorable", "En línea con el plan"}
_ASSUMPTION = ("Se supone que el rendimiento de costos actual "
               "continuará durante el resto del proyecto.")


class WorkerUnavailableError(RuntimeError):
    """The isolated calculation could not complete safely."""


def _request(values, key, session):
    for name, value in zip(("PV", "EV", "AC", "BAC"), values):
        if type(value) not in (int, float, str, bool, type(None)):
            raise ValueError(f"{name} debe ser un número válido.")
        if type(value) is str and len(value) > 128:
            raise ValueError(f"{name} supera la longitud permitida.")
        if type(value) is int and value.bit_length() > 1024:
            raise ValueError(f"{name} supera el tamaño permitido.")
        if type(value) is float and not math.isfinite(value):
            raise ValueError(f"{name} debe ser un número finito.")
    raw, tag = ipc.seal(key, "request", {"version": ipc.VERSION, "task": ipc.TASK,
        "session": session, "parent_pid": os.getpid(), "values": values})
    if len(raw) > MAX_REQUEST_BYTES:
        raise ValueError("Los datos EVM superan el tamaño permitido.")
    return raw, tag


def _decode(raw, key, session, expected_pid, request_mac):
    try:
        response, _ = ipc.open_message(key, "response", raw, MAX_RESPONSE_BYTES)
        if (type(response.get("version")) is not int or response["version"] != ipc.VERSION
                or response.get("task") != ipc.TASK or response.get("session") != session
                or type(response.get("parent_pid")) is not int or response["parent_pid"] != os.getpid()
                or type(response.get("pid")) is not int or response["pid"] != expected_pid
                or expected_pid <= 0 or expected_pid == os.getpid()
                or response.get("request_mac") != request_mac):
            raise ValueError
        common = {"version", "task", "session", "parent_pid", "pid", "request_mac"}
        if set(response) == common | {"error"} and response["error"] == "invalid_input":
            return None
        if set(response) != common | {"result"}:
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
    except (ValueError, TypeError, OverflowError, UnicodeError, RecursionError):
        raise WorkerUnavailableError("Respuesta del trabajador EVM inválida.") from None


def _spawn(raw, key, *, worker=WORKER):
    """Send the session key only through a dedicated anonymous pipe."""
    with tempfile.TemporaryDirectory(prefix="ai-agents-worker-") as directory:
        with tempfile.TemporaryFile(dir=directory) as out:
            read_fd, write_fd = os.pipe()
            try:
                try:
                    if os.write(write_fd, key) != len(key):
                        raise OSError("Short key write.")
                finally:
                    os.close(write_fd)
                process = subprocess.Popen(
                    [sys.executable, "-I", "-S", "-B", str(worker), str(read_fd)],
                    stdin=subprocess.PIPE, stdout=out, stderr=subprocess.DEVNULL,
                    cwd=directory, env={"LANG": "C.UTF-8"}, close_fds=True,
                    pass_fds=(read_fd,), shell=False, start_new_session=True,
                )
            finally:
                os.close(read_fd)
            with process:
                try:
                    process.communicate(input=raw, timeout=WALL_TIMEOUT_SECONDS)
                except BaseException:
                    process.kill()
                    process.wait()
                    raise
                if process.returncode != 0:
                    raise WorkerUnavailableError("El trabajador EVM no completó la tarea (compruebe Linux y libseccomp2).")
                out.seek(0)
                return process.pid, out.read(MAX_RESPONSE_BYTES + 1)


def calculate_evm_isolated(planned_value, earned_value, actual_cost, budget_at_completion):
    """Run the fixed EVM task with single-session authenticated IPC.

    No model/web secrets are passed. The ephemeral key is not persisted.
    Failure is closed: no in-process fallback.
    """
    key = secrets.token_bytes(ipc.KEY_BYTES)
    session = secrets.token_hex(16)
    raw, request_mac = _request([planned_value, earned_value, actual_cost, budget_at_completion], key, session)
    if sys.platform != "linux":
        raise WorkerUnavailableError("El trabajador EVM requiere Linux.")
    try:
        pid, output = _spawn(raw, key)
        result = _decode(output, key, session, pid, request_mac)
    except subprocess.TimeoutExpired:
        raise WorkerUnavailableError("Tiempo límite del trabajador EVM excedido.") from None
    except OSError:
        raise WorkerUnavailableError("No se pudo iniciar el trabajador EVM.") from None
    if result is None:
        raise ValueError("Los datos EVM no son válidos.")
    return result
