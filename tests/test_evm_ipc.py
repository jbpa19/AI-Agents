"""Authentication, request binding and real subprocess regression tests."""
import json
import os
import subprocess
import sys
import unittest
from unittest.mock import patch
from tools import evm_ipc as ipc
from tools import isolated_evm as broker
from tools.project_kpi import calculate_evm

VALUES = [80000, 70000, 75000, 100000]
KEY = b"k" * 32
SESSION = "a" * 32
TAG = "b" * 64


class TestIPCProtocol(unittest.TestCase):
    def request(self, **changes):
        body = {"version": ipc.VERSION, "task": ipc.TASK, "session": SESSION,
                "parent_pid": os.getpid(), "values": VALUES}
        body.update(changes)
        return body

    def response(self, **changes):
        body = {"version": ipc.VERSION, "task": ipc.TASK, "session": SESSION,
                "parent_pid": os.getpid(), "pid": os.getpid()+1,
                "request_mac": TAG, "result": calculate_evm(*VALUES)}
        body.update(changes)
        return body

    def decode(self, body, key=KEY, direction="response", **expected):
        args = {"key": KEY, "session": SESSION, "expected_pid": os.getpid()+1,
                "request_mac": TAG}
        args.update(expected)
        raw, _ = ipc.seal(key, direction, body)
        return broker._decode(raw, **args)

    def test_valid_roundtrip(self):
        raw, tag = ipc.seal(KEY, "request", self.request())
        self.assertEqual(ipc.open_message(KEY, "request", raw, 2048), (self.request(), tag))

    def test_response_verified(self):
        self.assertEqual(self.decode(self.response()), calculate_evm(*VALUES))

    def test_wrong_key_denied(self):
        with self.assertRaises(broker.WorkerUnavailableError):
            self.decode(self.response(), key=b"x"*32)

    def test_direction_confusion_denied(self):
        with self.assertRaises(broker.WorkerUnavailableError):
            self.decode(self.response(), direction="request")

    def test_tampered_result_denied(self):
        raw, _ = ipc.seal(KEY, "response", self.response())
        envelope = json.loads(raw)
        envelope["body"]["result"]["CPI"] = 1.5
        with self.assertRaises(broker.WorkerUnavailableError):
            broker._decode(json.dumps(envelope).encode(), KEY, SESSION, os.getpid()+1, TAG)

    def test_replayed_session_denied(self):
        with self.assertRaises(broker.WorkerUnavailableError):
            self.decode(self.response(), session="c"*32)

    def test_request_binding_denied(self):
        with self.assertRaises(broker.WorkerUnavailableError):
            self.decode(self.response(), request_mac="c"*64)

    def test_wrong_child_pid_denied(self):
        with self.assertRaises(broker.WorkerUnavailableError):
            self.decode(self.response(pid=os.getpid()+2))

    def test_wrong_parent_pid_denied(self):
        with self.assertRaises(broker.WorkerUnavailableError):
            self.decode(self.response(parent_pid=os.getpid()+2))

    def test_wrong_task_denied(self):
        with self.assertRaises(broker.WorkerUnavailableError):
            self.decode(self.response(task="web.read"))

    def test_wrong_version_denied(self):
        with self.assertRaises(broker.WorkerUnavailableError):
            self.decode(self.response(version=1))

    def test_duplicate_keys_denied(self):
        raw, _ = ipc.seal(KEY, "request", self.request())
        raw = raw.replace(b'"version":2', b'"version":2,"version":2')
        with self.assertRaises(ValueError):
            ipc.open_message(KEY, "request", raw, 2048)

    def test_unsigned_request_denied(self):
        with self.assertRaises(ValueError):
            ipc.open_message(KEY, "request", json.dumps(self.request()).encode(), 2048)

    def test_wrong_request_role_denied(self):
        with self.assertRaises(ValueError):
            ipc.validate_request(self.request(task="web.read"), os.getpid())

    def test_wrong_request_parent_denied(self):
        with self.assertRaises(ValueError):
            ipc.validate_request(self.request(parent_pid=os.getpid()+1), os.getpid())

    def test_authenticated_error(self):
        body = self.response()
        del body["result"]
        body["error"] = "invalid_input"
        self.assertIsNone(self.decode(body))


@unittest.skipUnless(sys.platform == "linux", "Linux worker required")
class TestIPCIntegration(unittest.TestCase):
    def test_wrong_key_rejected_by_real_worker(self):
        raw, _ = broker._request(VALUES, KEY, SESSION)
        with self.assertRaises(broker.WorkerUnavailableError):
            broker._spawn(raw, b"x"*32)

    def test_authenticated_wrong_parent_rejected_by_real_worker(self):
        body = {"version": ipc.VERSION, "task": ipc.TASK, "session": SESSION,
                "parent_pid": os.getpid()+1, "values": VALUES}
        raw, _ = ipc.seal(KEY, "request", body)
        with self.assertRaises(broker.WorkerUnavailableError):
            broker._spawn(raw, KEY)

    def test_two_real_sessions_distinct(self):
        with patch.object(broker, "_spawn", wraps=broker._spawn) as spawn:
            self.assertEqual(broker.calculate_evm_isolated(*VALUES), calculate_evm(*VALUES))
            self.assertEqual(broker.calculate_evm_isolated(*VALUES), calculate_evm(*VALUES))
        (raw1, key1), (raw2, key2) = [call.args for call in spawn.call_args_list]
        self.assertNotEqual(key1, key2)
        body1, _ = ipc.open_message(key1, "request", raw1, 2048)
        body2, _ = ipc.open_message(key2, "request", raw2, 2048)
        self.assertNotEqual(body1["session"], body2["session"])
        self.assertNotIn(key1.hex().encode(), raw1)

    def test_timeout_kills_and_reaps_child(self):
        with patch.object(broker.subprocess, "Popen") as launch:
            child = launch.return_value
            child.communicate.side_effect = subprocess.TimeoutExpired("worker", 5)
            with self.assertRaisesRegex(broker.WorkerUnavailableError, "Tiempo"):
                broker.calculate_evm_isolated(*VALUES)
            child.kill.assert_called_once()
            child.wait.assert_called_once()
