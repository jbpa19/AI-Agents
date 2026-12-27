"""Linux integration and fail-closed tests for the fixed EVM worker."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from tools import isolated_evm as broker
from tools import evm_ipc as ipc
from tools.project_kpi import calculate_evm

VALUES = (80000, 70000, 75000, 100000)
KEY = b'k' * 32
SESSION = 'a' * 32


@unittest.skipUnless(sys.platform == "linux", "Linux worker required")
class TestIsolatedEVM(unittest.TestCase):
    def run_worker(self, payload):
        return broker._spawn(payload, KEY)

    def response(self, result, pid=None):
        return ipc.seal(KEY, "response", {"version": ipc.VERSION, "task": ipc.TASK,
            "session": SESSION, "parent_pid": os.getpid(), "pid": pid or os.getpid()+1,
            "request_mac": "b"*64, "result": result})[0]

    def test_matches_deterministic_calculation(self):
        self.assertEqual(broker.calculate_evm_isolated(*VALUES), calculate_evm(*VALUES))

    def test_accepts_numeric_strings(self):
        self.assertEqual(broker.calculate_evm_isolated(*map(str, VALUES)), calculate_evm(*VALUES))

    def test_child_pid_is_different(self):
        raw, tag = broker._request(list(VALUES), KEY, SESSION)
        pid, output = self.run_worker(raw)
        self.assertNotEqual(pid, os.getpid())
        self.assertEqual(broker._decode(output, KEY, SESSION, pid, tag), calculate_evm(*VALUES))

    def test_invalid_evm_inputs(self):
        for values in ((0, 70, 75, 100), (80, 101, 75, 100), (True, 70, 75, 100)):
            with self.subTest(values=values), self.assertRaises(ValueError):
                broker.calculate_evm_isolated(*values)

    def test_nonfinite_rejected_before_launch(self):
        with patch.object(broker.subprocess, "Popen") as run:
            for value in (float("nan"), float("inf"), float("-inf")):
                with self.assertRaises(ValueError):
                    broker.calculate_evm_isolated(value, *VALUES[1:])
            run.assert_not_called()

    def test_oversized_and_nonprimitive_input(self):
        with patch.object(broker.subprocess, "Popen") as run:
            for value in ("x" * 129, 10**400, object()):
                with self.assertRaises(ValueError):
                    broker.calculate_evm_isolated(value, *VALUES[1:])
            run.assert_not_called()

    def test_unrecognized_worker_requests_denied(self):
        for data in (b"{}", b'{"version":1,"values":[1,2,3,4],"task":"shell"}',
                     b'{"version":true,"values":[1,2,3,4]}', b"x" * (broker.MAX_REQUEST_BYTES + 1)):
            with self.subTest(data=data[:30]), self.assertRaises(broker.WorkerUnavailableError):
                self.run_worker(data)

    def test_worker_limits_and_no_new_privs(self):
        # Apply in a throwaway process, never in the test runner.
        code = (
            "import importlib.util, resource, json\n"
            f"spec=importlib.util.spec_from_file_location('w',{str(broker.WORKER)!r})\n"
            "w=importlib.util.module_from_spec(spec); spec.loader.exec_module(w)\n"
            "w.apply_worker_limits()\n"
            "print(json.dumps({'cpu': resource.getrlimit(resource.RLIMIT_CPU),"
            "'as': resource.getrlimit(resource.RLIMIT_AS),"
            "'fsize': resource.getrlimit(resource.RLIMIT_FSIZE),"
            "'fd': resource.getrlimit(resource.RLIMIT_NOFILE),"
            "'core': resource.getrlimit(resource.RLIMIT_CORE),"
            "'nnp': w.ctypes.CDLL(None).prctl(w.PR_GET_NO_NEW_PRIVS,0,0,0,0)}))"
        )
        run = subprocess.run([sys.executable, "-I", "-S", "-B", "-c", code],
                             capture_output=True, check=True, timeout=5)
        limits = json.loads(run.stdout)
        for name, maximum in (("cpu",2), ("as",128*1024*1024),
                              ("fsize",16384), ("fd",32), ("core",0)):
            self.assertEqual(limits[name][0], limits[name][1])
            self.assertTrue(0 <= limits[name][0] <= maximum)
        self.assertEqual(limits["nnp"], 1)

    def test_broker_launch_uses_minimal_environment_and_temp_cwd(self):
        real_popen = subprocess.Popen
        with patch.dict(os.environ, {"AI_AGENTS_TEST_SECRET": "private"}):
            with patch.object(broker.subprocess, "Popen", wraps=real_popen) as launch:
                broker.calculate_evm_isolated(*VALUES)
                args, kwargs = launch.call_args
                self.assertEqual(args[0][:-1], [sys.executable, "-I", "-S", "-B", str(broker.WORKER)])
                self.assertEqual(kwargs["pass_fds"], (int(args[0][-1]),))
                self.assertEqual(kwargs["env"], {"LANG": "C.UTF-8"})
                self.assertFalse(kwargs["shell"])
                self.assertTrue(kwargs["close_fds"])
                self.assertTrue(kwargs["start_new_session"])
                self.assertEqual(broker.WALL_TIMEOUT_SECONDS, 5)
                self.assertFalse(Path(kwargs["cwd"]).exists())

    def test_timeout_fails_closed(self):
        with patch.object(broker, "_spawn", side_effect=subprocess.TimeoutExpired("worker", 5)):
            with self.assertRaisesRegex(broker.WorkerUnavailableError, "Tiempo"):
                broker.calculate_evm_isolated(*VALUES)

    def test_launch_error_does_not_relay_details(self):
        with patch.object(broker.subprocess, "Popen", side_effect=OSError("PRIVATE")):
            with self.assertRaises(broker.WorkerUnavailableError) as failure:
                broker.calculate_evm_isolated(*VALUES)
            self.assertNotIn("PRIVATE", str(failure.exception))

    def test_nonzero_exit_fails_closed(self):
        with patch.object(broker.subprocess, "Popen") as launch:
            child = launch.return_value
            child.returncode = 2
            with self.assertRaises(broker.WorkerUnavailableError):
                broker.calculate_evm_isolated(*VALUES)

    def test_bad_worker_response_denied(self):
        for raw in (b"", b"not JSON", b"x" * 16385, b'{"version":1,"pid":1,"result":{}}'):
            with self.subTest(raw=raw[:30]), self.assertRaises(broker.WorkerUnavailableError):
                broker._decode(raw, KEY, SESSION, os.getpid()+1, 'b'*64)

    def test_fake_same_process_response_denied(self):
        payload = self.response(calculate_evm(*VALUES), os.getpid())
        with self.assertRaises(broker.WorkerUnavailableError):
            broker._decode(payload, KEY, SESSION, os.getpid(), 'b'*64)

    def test_nonfinite_worker_output_denied(self):
        result = calculate_evm(*VALUES)
        result["CPI"] = float("inf")
        with self.assertRaises(ValueError):
            self.response(result)

    def test_analyst_uses_isolated_worker(self):
        from agents import analyst
        self.assertIs(analyst.calculate_evm, broker.calculate_evm_isolated)
        with patch.object(analyst, "calculate_evm", side_effect=broker.WorkerUnavailableError("worker failed")), \
             patch.object(analyst.llm, "invoke") as invoke:
            result = analyst.analyze_project(*VALUES)
            self.assertTrue(result.startswith("Error"))
            invoke.assert_not_called()
