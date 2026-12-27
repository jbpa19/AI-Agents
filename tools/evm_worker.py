"""Fixed-purpose Linux EVM worker; executed only by the trusted broker.

No Ollama, web tools or application credentials are needed. A default-deny
seccomp filter confines the calculation phase after trusted startup.
"""
import ctypes
import errno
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


# libseccomp API constants, from seccomp.h.
_SCMP_ACT_ALLOW = 0x7FFF0000
_SCMP_ACT_ERRNO = 0x00050000
_SCMP_CMP_EQ = 4


class _ArgCmp(ctypes.Structure):
    _fields_ = [("arg", ctypes.c_uint), ("op", ctypes.c_int),
                ("datum_a", ctypes.c_uint64), ("datum_b", ctypes.c_uint64)]


# No path-based filesystem calls, socket operations, process creation,
# execution, process inspection, IPC or privilege-changing calls are allowed.
# Python needs only memory management, signal/runtime and descriptor I/O.
_RUNTIME_SYSCALLS = (
    "brk", "mmap", "mprotect", "munmap", "mremap", "madvise",
    "futex", "rt_sigreturn", "rt_sigprocmask", "sigaltstack",
    "getpid", "gettid", "clock_gettime", "exit", "exit_group",
)


def apply_worker_seccomp():
    """Load a native-architecture, default-EPERM syscall allowlist.

    Called after loading trusted code, before reading the task. Any failure
    aborts execution. The broker passes only stdin, stdout and stderr.
    """
    lib = ctypes.CDLL("libseccomp.so.2", use_errno=True)
    lib.seccomp_init.argtypes = [ctypes.c_uint32]
    lib.seccomp_init.restype = ctypes.c_void_p
    lib.seccomp_syscall_resolve_name.argtypes = [ctypes.c_char_p]
    lib.seccomp_syscall_resolve_name.restype = ctypes.c_int
    lib.seccomp_rule_add_array.argtypes = [
        ctypes.c_void_p, ctypes.c_uint32, ctypes.c_int, ctypes.c_uint,
        ctypes.POINTER(_ArgCmp),
    ]
    lib.seccomp_rule_add_array.restype = ctypes.c_int
    lib.seccomp_load.argtypes = [ctypes.c_void_p]
    lib.seccomp_load.restype = ctypes.c_int
    lib.seccomp_release.argtypes = [ctypes.c_void_p]
    lib.seccomp_release.restype = None

    ctx = lib.seccomp_init(_SCMP_ACT_ERRNO | errno.EPERM)
    if not ctx:
        raise RuntimeError("Cannot initialize worker syscall filter.")

    def allow(name, fd=None):
        number = lib.seccomp_syscall_resolve_name(name.encode("ascii"))
        if number < 0:
            raise RuntimeError("Required syscall unavailable.")
        cmp = _ArgCmp(0, _SCMP_CMP_EQ, fd, 0) if fd is not None else None
        if lib.seccomp_rule_add_array(
            ctx, _SCMP_ACT_ALLOW, number, int(cmp is not None),
            ctypes.byref(cmp) if cmp is not None else None,
        ) != 0:
            raise RuntimeError("Cannot configure worker syscall filter.")

    try:
        for name in _RUNTIME_SYSCALLS:
            allow(name)
        allow("read", 0)
        for fd in (1, 2):
            allow("write", fd)
        for fd in (0, 1, 2):
            allow("close", fd)
        if lib.seccomp_load(ctx) != 0:
            raise RuntimeError("Cannot activate worker syscall filter.")
    finally:
        lib.seccomp_release(ctx)


def _load_calculator():
    spec = importlib.util.spec_from_file_location(
        "_evm_calculator", Path(__file__).resolve().with_name("project_kpi.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.calculate_evm


def _read_request():
    raw = bytearray()
    while len(raw) <= MAX_REQUEST_BYTES:
        chunk = os.read(0, MAX_REQUEST_BYTES + 1 - len(raw))
        if not chunk:
            break
        raw.extend(chunk)
    return bytes(raw)


def _write_response(output):
    while output:
        written = os.write(1, output)
        if written <= 0:
            raise RuntimeError("Cannot write worker response.")
        output = output[written:]


def main():
    try:
        apply_worker_limits()
        calculate = _load_calculator()
        # Initialize JSON codecs using trusted data before restricting I/O.
        json.loads(json.dumps({"version": 1}).encode("utf-8"))
        apply_worker_seccomp()
        raw = _read_request()
        if len(raw) > MAX_REQUEST_BYTES:
            return 2
        request = json.loads(raw)
        if (type(request) is not dict or set(request) != {"version", "values"}
                or type(request["version"]) is not int or request["version"] != 1
                or type(request["values"]) is not list or len(request["values"]) != 4
                or any(type(v) not in (int, float, str, bool, type(None))
                       for v in request["values"])):
            return 2
        try:
            result = calculate(*request["values"])
            payload = {"version": 1, "pid": os.getpid(), "result": result}
        except ValueError:
            payload = {"version": 1, "pid": os.getpid(), "error": "invalid_input"}
        output = json.dumps(payload, allow_nan=False).encode("utf-8")
        if len(output) > MAX_RESPONSE_BYTES:
            return 2
        _write_response(output)
        return 0
    except Exception:
        # Do not relay exception details or input values across the boundary.
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
