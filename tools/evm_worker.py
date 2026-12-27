"""Fixed-purpose Linux EVM worker; executed only by the trusted broker.

No Ollama, web tools or application credentials are needed. Resource limits
and no_new_privs are defense in depth, not a filesystem/network sandbox.
"""
import ctypes
import importlib.util
import json
import os
from pathlib import Path
import resource
import sys

MAX_REQUEST_BYTES = 1024
MAX_RESPONSE_BYTES = 16384
PR_SET_NO_NEW_PRIVS = 38
PR_GET_NO_NEW_PRIVS = 39


def apply_worker_limits():
    """Lower hard and soft limits; never relax a pre-existing restriction."""
    if sys.platform != "linux":
        raise RuntimeError("Linux worker required.")
    for kind, requested in (
        (resource.RLIMIT_CPU, 2),
        (resource.RLIMIT_AS, 128 * 1024 * 1024),
        (resource.RLIMIT_FSIZE, MAX_RESPONSE_BYTES),
        (resource.RLIMIT_NOFILE, 32),
        (resource.RLIMIT_CORE, 0),
    ):
        soft, hard = resource.getrlimit(kind)
        limit = min(v for v in (requested, soft, hard) if v != resource.RLIM_INFINITY)
        resource.setrlimit(kind, (limit, limit))
    libc = ctypes.CDLL(None, use_errno=True)
    libc.prctl.argtypes = [ctypes.c_int, ctypes.c_ulong, ctypes.c_ulong,
                           ctypes.c_ulong, ctypes.c_ulong]
    libc.prctl.restype = ctypes.c_int
    if libc.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:
        raise RuntimeError("Cannot set worker privilege restriction.")
    if libc.prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) != 1:
        raise RuntimeError("Cannot verify worker privilege restriction.")


def main():
    try:
        apply_worker_limits()
        raw = sys.stdin.buffer.read(MAX_REQUEST_BYTES + 1)
        if len(raw) > MAX_REQUEST_BYTES:
            return 2
        request = json.loads(raw)
        if (type(request) is not dict or set(request) != {"version", "values"}
                or type(request["version"]) is not int or request["version"] != 1
                or type(request["values"]) is not list or len(request["values"]) != 4
                or any(type(v) not in (int, float, str, bool, type(None))
                       for v in request["values"])):
            return 2
        # Load only the fixed, trusted deterministic module; -I -S excludes
        # user site packages and the current directory from Python imports.
        spec = importlib.util.spec_from_file_location(
            "_evm_calculator", Path(__file__).resolve().with_name("project_kpi.py"))
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        try:
            result = module.calculate_evm(*request["values"])
            payload = {"version": 1, "pid": os.getpid(), "result": result}
        except ValueError:
            payload = {"version": 1, "pid": os.getpid(), "error": "invalid_input"}
        output = json.dumps(payload, allow_nan=False).encode("utf-8")
        if len(output) > MAX_RESPONSE_BYTES:
            return 2
        sys.stdout.buffer.write(output)
        return 0
    except Exception:
        # Do not relay exception details or input values across the boundary.
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
