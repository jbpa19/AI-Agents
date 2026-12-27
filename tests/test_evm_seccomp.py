"""Real Linux syscall denial tests; all probes run in disposable children."""
import errno
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from tools import evm_worker
from tools import isolated_evm as broker
from tools.project_kpi import calculate_evm


@unittest.skipUnless(sys.platform == "linux", "Linux seccomp required")
class TestEVMSeccomp(unittest.TestCase):
    def probe(self, expression):
        # The file is a synthetic fixture, never user data. The parent stays unrestricted.
        with tempfile.TemporaryDirectory() as directory:
            sentinel = Path(directory) / "sentinel.txt"
            sentinel.write_text("synthetic")
            new_file = Path(directory) / "new.txt"
            source = (
                "import importlib.util, os, socket, errno\n"
                f"spec=importlib.util.spec_from_file_location('w',{str(broker.WORKER)!r})\n"
                "w=importlib.util.module_from_spec(spec); spec.loader.exec_module(w)\n"
                f"sentinel={str(sentinel)!r}\n"
                f"new_file={str(new_file)!r}\n"
                "w.apply_worker_limits()\n"
                "w.apply_worker_seccomp()\n"
                "try:\n"
                f"    {expression}\n"
                "except OSError as e:\n"
                "    os.write(1, str(e.errno).encode('ascii'))\n"
                "else:\n"
                "    os.write(1, b'allowed')\n"
            )
            run = subprocess.run([sys.executable, "-I", "-S", "-B", "-c", source],
                                 input=b"", capture_output=True, timeout=5, check=False)
            self.assertEqual(run.returncode, 0, run.stderr)
            self.assertEqual(run.stdout, str(errno.EPERM).encode("ascii"))
            self.assertEqual(sentinel.read_text(), "synthetic")
            self.assertFalse(new_file.exists())

    def test_file_read_denied(self):
        self.probe("os.open(sentinel, os.O_RDONLY)")

    def test_existing_file_write_denied(self):
        self.probe("os.open(sentinel, os.O_WRONLY | os.O_TRUNC)")

    def test_file_creation_denied(self):
        self.probe("os.open(new_file, os.O_WRONLY | os.O_CREAT, 0o600)")

    def test_file_deletion_denied(self):
        self.probe("os.unlink(sentinel)")

    def test_path_metadata_denied(self):
        self.probe("os.stat(sentinel)")

    def test_directory_listing_denied(self):
        self.probe("os.listdir(os.path.dirname(sentinel))")

    def test_ipv4_tcp_socket_denied(self):
        self.probe("socket.socket(socket.AF_INET, socket.SOCK_STREAM)")

    def test_ipv6_udp_socket_denied(self):
        self.probe("socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)")

    def test_unix_socket_denied(self):
        self.probe("socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)")

    def test_process_creation_denied(self):
        self.probe("pid=os.fork(); os._exit(3) if pid == 0 else None")

    def test_program_execution_denied(self):
        self.probe("os.execve('/bin/true', ['/bin/true'], {})")

    def test_signal_syscall_denied(self):
        self.probe("os.kill(os.getpid(), 0)")

    def test_read_wrong_descriptor_denied(self):
        self.probe("os.read(1, 1)")

    def test_write_wrong_descriptor_denied(self):
        self.probe("os.write(0, b'x')")

    def test_valid_calculation_with_filter(self):
        values = (80000, 70000, 75000, 100000)
        self.assertEqual(broker.calculate_evm_isolated(*values), calculate_evm(*values))

    def test_missing_library_aborts_filter(self):
        with patch.object(evm_worker.ctypes, "CDLL", side_effect=OSError("missing")):
            with self.assertRaises(OSError):
                evm_worker.apply_worker_seccomp()

    def test_filter_failure_prevents_task_processing(self):
        with patch.object(evm_worker, "apply_worker_limits"), \
             patch.object(evm_worker, "_load_calculator") as load, \
             patch.object(evm_worker, "_read_key", return_value=b"k"*32), \
             patch.object(evm_worker, "apply_worker_seccomp", side_effect=RuntimeError("failed")) as activate, \
             patch.object(evm_worker, "_read_request") as read:
            self.assertEqual(evm_worker.main(), 2)
            activate.assert_called_once()
            read.assert_not_called()
            load.return_value.assert_not_called()
