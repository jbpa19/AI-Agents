"""Offline tests of the confined source selector and parent web mediation."""
import json
import os
import sys
import unittest
from unittest.mock import patch
from types import SimpleNamespace

from interfaces import agent_identity, web_authorization as policy
from interfaces.agent_identity import AgentIdentity
from interfaces.web_authorization import WebPermission
from tools import evm_ipc as ipc
from tools import research_broker as broker

GOOD = {"title": "Example", "url": "https://example.test/page", "description": "Useful"}
KEY = b"k" * 32
TAG = "b" * 64


@unittest.skipUnless(sys.platform == "linux", "Linux worker required")
class TestResearchBroker(unittest.TestCase):
    def setUp(self):
        for module, name in ((agent_identity, "_issued"), (policy, "_active_grants")):
            p = patch.object(module, name, {})
            p.start()
            self.addCleanup(p.stop)
        audit = patch.object(policy, "record_decision")
        audit.start()
        self.addCleanup(audit.stop)
        credential = agent_identity.issue_agent_identity(AgentIdentity.RESEARCHER)
        self.authorization = policy.grant_research_web(True, identity=credential)

    def select(self, results):
        return broker.select_sources(results, authorization=self.authorization)

    def body(self):
        return {"version": broker.VERSION, "task": broker.TASK, "session": "a"*32,
                "parent_pid": os.getpid(), "grant_id": self.authorization.request_id.hex,
                "agent_id": self.authorization.credential.instance_id.hex,
                "candidates": [GOOD]}

    def response(self, **updates):
        body = self.body()
        response = {k: v for k,v in body.items() if k != "candidates"}
        response.update(pid=os.getpid()+1, request_mac=TAG, indices=[0])
        response.update(updates)
        return ipc.seal(KEY, "response", response, domain=broker.DOMAIN)[0]

    def decode(self, **updates):
        return broker._decode(self.response(**updates), KEY, self.body(), TAG, os.getpid()+1)

    def test_real_worker_selects_from_snapshot(self):
        results = [GOOD, {**GOOD, "url":"file:///tmp/test"},
                   {**GOOD, "title":"Error de búsqueda"}, {**GOOD, "description":""}]
        self.assertEqual(self.select(results), [GOOD])

    def test_real_worker_preserves_order_and_url(self):
        results = [{**GOOD, "url": f"https://example.test/{i}"} for i in range(7)]
        self.assertEqual(self.select(results), results[:5])

    def test_malformed_results_skipped(self):
        self.assertEqual(self.select([None, {}, {**GOOD, "title": 1}, GOOD]), [GOOD])

    def test_oversized_url_rejected_not_truncated(self):
        self.assertEqual(self.select([{**GOOD, "url": "https://example.test/"+"x"*2048}]), [])

    def test_text_is_bounded(self):
        result, = self.select([{**GOOD, "title":"x"*500, "description":"y"*2000}])
        self.assertEqual(len(result["title"]), 256)
        self.assertEqual(len(result["description"]), 1024)

    def test_no_grant_denied_before_worker(self):
        with patch.object(broker, "_spawn") as spawn, self.assertRaises(PermissionError):
            broker.select_sources([GOOD], authorization=None)
        spawn.assert_not_called()

    def test_revoked_grant_denied_before_worker(self):
        policy.revoke_web_authorization(self.authorization)
        with patch.object(broker, "_spawn") as spawn, self.assertRaises(PermissionError):
            self.select([GOOD])
        spawn.assert_not_called()

    def test_scope_denied(self):
        cred = agent_identity.issue_agent_identity(AgentIdentity.RESEARCHER)
        grant = policy.grant_research_web(True, identity=cred, permissions=frozenset({WebPermission.SEARCH}))
        with patch.object(broker, "_spawn") as spawn, self.assertRaises(PermissionError):
            broker.select_sources([GOOD], authorization=grant)
        spawn.assert_not_called()

    def test_revocation_during_worker_denies_result(self):
        real_spawn = broker._spawn
        def run(*args, **kwargs):
            output = real_spawn(*args, **kwargs)
            policy.revoke_web_authorization(self.authorization)
            return output
        with patch.object(broker, "_spawn", side_effect=run), self.assertRaises(PermissionError):
            self.select([GOOD])

    def test_valid_signed_selection(self):
        self.assertEqual(self.decode(), [GOOD])

    def test_out_of_range_duplicate_bool_indices_denied(self):
        for indices in ([1], [-1], [0, 0], [True], ["0"]):
            with self.subTest(indices=indices), self.assertRaises(ValueError):
                self.decode(indices=indices)

    def test_child_cannot_supply_new_url(self):
        with self.assertRaises(ValueError):
            self.decode(url="https://not-in-snapshot.test")

    def test_grant_binding_denied(self):
        with self.assertRaises(ValueError):
            self.decode(grant_id="f"*32)

    def test_identity_binding_denied(self):
        with self.assertRaises(ValueError):
            self.decode(agent_id="f"*32)

    def test_pid_binding_denied(self):
        with self.assertRaises(ValueError):
            self.decode(pid=os.getpid()+2)

    def test_session_binding_denied(self):
        with self.assertRaises(ValueError):
            self.decode(session="f"*32)

    def test_wrong_protocol_domain_denied(self):
        with self.assertRaises(ValueError):
            ipc.open_message(KEY, "response", self.response(), 16384)

    def test_tampered_indices_denied(self):
        data = json.loads(self.response())
        data["body"]["indices"] = []
        with self.assertRaises(ValueError):
            broker._decode(json.dumps(data).encode(), KEY, self.body(), TAG, os.getpid()+1)

    def test_worker_failure_no_fallback(self):
        with patch.object(broker, "_spawn", side_effect=OSError("private")), \
             self.assertRaisesRegex(broker.ResearchWorkerError, "verificar"):
            self.select([GOOD])

    def test_worker_receives_only_correlation_ids_not_credentials(self):
        with patch.object(broker, "_spawn", wraps=broker._spawn) as spawn:
            self.select([GOOD])
        raw, key = spawn.call_args.args
        body, _ = ipc.open_message(key, "request", raw, broker.MAX_INPUT, domain=broker.DOMAIN)
        self.assertEqual(set(body), {"version", "task", "session", "parent_pid",
                                     "grant_id", "agent_id", "candidates"})
        self.assertNotIn(self.authorization.credential.signature.hex().encode(), raw)

    def test_worker_rejects_wrong_task_even_with_valid_mac(self):
        body = self.body()
        body["task"] = "web.read"
        raw, _ = ipc.seal(KEY, "request", body, domain=broker.DOMAIN)
        from tools.isolated_evm import WorkerUnavailableError
        with self.assertRaises(WorkerUnavailableError):
            broker._spawn(raw, KEY, worker=broker.WORKER)

    def test_filter_failure_prevents_reading_request(self):
        from tools import research_plan_worker as worker
        from unittest.mock import MagicMock
        runtime = MagicMock()
        runtime._load_protocol.return_value = ipc
        runtime._read_key.return_value = KEY
        runtime.apply_worker_seccomp.side_effect = RuntimeError("failed")
        with patch.object(worker, "_load_runtime", return_value=runtime), \
             patch.object(worker, "_read_request") as read:
            self.assertEqual(worker.main(), 2)
            runtime.apply_worker_seccomp.assert_called_once()
            read.assert_not_called()

    def test_research_uses_original_grant_and_limits_reads(self):
        from agents import researcher
        results = [{**GOOD, "url":f"https://example.test/{i}"} for i in range(5)]
        with patch.object(researcher, "search_web", return_value=results), \
             patch.object(researcher, "read_webpage", return_value={"success":True,"title":"Title","content":"Content about EVM"}) as read, \
             patch.object(researcher, "llm") as llm:
            llm.invoke.return_value = SimpleNamespace(content='{"status":"ok","claims":[{"kind":"interpretation","source_id":"S1","quote":"Content about EVM","text":"Report"}]}')
            report = researcher.research("test", authorization=self.authorization)
        self.assertIn("Report", report)
        self.assertEqual(read.call_count, 3)
        for i, call in enumerate(read.call_args_list):
            self.assertEqual(call.args[0], results[i]["url"])
            self.assertIs(call.kwargs["authorization"], self.authorization)

    def test_worker_failure_prevents_page_reads_and_model(self):
        from agents import researcher
        with patch.object(researcher, "search_web", return_value=[GOOD]), \
             patch.object(broker, "_spawn", side_effect=OSError("failed")), \
             patch.object(researcher, "read_webpage") as read, patch.object(researcher, "llm") as llm:
            with self.assertRaises(broker.ResearchWorkerError):
                researcher.research("test", authorization=self.authorization)
        read.assert_not_called()
        llm.invoke.assert_not_called()
