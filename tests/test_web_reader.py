"""Offline regression tests for the web reader's security controls.

DNS and HTTP transports are mocked: no external connections are made.
"""

import socket
import unittest
from unittest.mock import MagicMock, patch

from tools import web_reader
from interfaces.web_authorization import grant_research_web


URL = "https://example.test/article"
PUBLIC_IPV4 = "8.8.8.8"
PUBLIC_IPV6 = "2001:4860:4860::8888"
MAX_DOWNLOAD = 2 * 1024 * 1024


def dns_record(ip, port=443):
    """Build a simulated getaddrinfo record for either IP family."""
    ipv6 = ":" in ip
    family = socket.AF_INET6 if ipv6 else socket.AF_INET
    address = (ip, port, 0, 0) if ipv6 else (ip, port)
    return (family, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", address)


from interfaces.agent_identity import issue_agent_identity, AgentIdentity


def grant_for_test(allow_web, **kwargs):
    if allow_web is True:
        kwargs.setdefault("identity", issue_agent_identity(AgentIdentity.RESEARCHER))
    return grant_research_web(allow_web, **kwargs)


class TestWebReaderSecurity(unittest.TestCase):

    def setUp(self):
        identities = patch("interfaces.agent_identity._issued", {})
        identities.start()
        self.addCleanup(identities.stop)
        grants = patch("interfaces.web_authorization._active_grants", {})
        grants.start()
        self.addCleanup(grants.stop)
        audit = patch("interfaces.web_authorization.record_decision")
        audit.start()
        self.addCleanup(audit.stop)
        self.authorization = grant_for_test(True)
        dns_patch = patch.object(web_reader.socket, "getaddrinfo")
        https_patch = patch.object(web_reader.urllib3, "HTTPSConnectionPool")
        http_patch = patch.object(web_reader.urllib3, "HTTPConnectionPool")
        self.dns = dns_patch.start()
        self.https = https_patch.start()
        self.http = http_patch.start()
        self.addCleanup(dns_patch.stop)
        self.addCleanup(https_patch.stop)
        self.addCleanup(http_patch.stop)

        self.dns.return_value = [dns_record(PUBLIC_IPV4)]
        self.pool = MagicMock()
        self.https.return_value = self.pool
        self.http.return_value = self.pool
        self.response = MagicMock()
        self.pool.request.return_value = self.response
        self.response.status = 200
        self.response.headers = {"Content-Type": "text/html"}
        self.response.stream.return_value = [
            b"<html><head><title>Test article</title></head>"
            b"<body><main>Public article content</main></body></html>"
        ]

    def read_webpage(self, url, max_chars=8000):
        return web_reader.read_webpage(
            url, max_chars, authorization=self.authorization
        )

    def assert_no_transport(self):
        self.https.assert_not_called()
        self.http.assert_not_called()

    def assert_rejected(self, url):
        result = self.read_webpage(url)
        self.assertFalse(result["success"])
        self.assert_no_transport()

    def test_unsupported_schemes(self):
        for url in ("file:///tmp/example", "ftp://example.test",
                    "javascript:alert(1)", "//example.test"):
            with self.subTest(url=url):
                self.assert_rejected(url)
        self.dns.assert_not_called()

    def test_missing_hostname(self):
        self.assert_rejected("https:///article")
        self.dns.assert_not_called()

    def test_embedded_credentials_blocked(self):
        self.assert_rejected("https://user:password@example.test/")
        self.dns.assert_not_called()

    def test_nonstandard_port_blocked(self):
        self.assert_rejected("https://example.test:8443/")
        self.dns.assert_not_called()

    def test_local_hostnames_blocked(self):
        for host in ("localhost", "LOCALHOST.", "device.local",
                     "sub.localhost"):
            with self.subTest(host=host):
                self.assert_rejected("https://" + host + "/")
        self.dns.assert_not_called()

    def test_literal_ipv4_and_ipv6_blocked(self):
        for host in ("127.0.0.1", "10.0.0.1", PUBLIC_IPV4,
                     "[::1]", "[" + PUBLIC_IPV6 + "]"):
            with self.subTest(host=host):
                self.assert_rejected("https://" + host + "/")
        self.dns.assert_not_called()

    def test_nonpublic_dns_results_blocked(self):
        for ip in ("127.0.0.1", "10.0.0.1", "172.16.0.1",
                   "192.168.0.1", "169.254.1.1", "100.64.0.1",
                   "::1", "fc00::1", "fe80::1"):
            with self.subTest(ip=ip):
                self.dns.return_value = [dns_record(ip)]
                self.assert_rejected(URL)

    def test_mixed_public_and_private_dns_results_blocked(self):
        self.dns.return_value = [
            dns_record(PUBLIC_IPV4), dns_record("192.168.0.1")
        ]
        self.assert_rejected(URL)

    def test_dns_failure_blocked(self):
        self.dns.side_effect = socket.gaierror("simulated failure")
        self.assert_rejected(URL)

    def test_empty_dns_result_blocked(self):
        self.dns.return_value = []
        self.assert_rejected(URL)

    def test_pinned_https_destination_and_tls_hostname(self):
        result = self.read_webpage(URL + "?q=test")

        self.assertTrue(result["success"])
        self.dns.assert_called_once_with(
            "example.test", 443, type=socket.SOCK_STREAM,
            proto=socket.IPPROTO_TCP
        )
        options = self.https.call_args.kwargs
        self.assertEqual(options["host"], PUBLIC_IPV4)
        self.assertEqual(options["port"], 443)
        self.assertEqual(options["server_hostname"], "example.test")
        self.assertEqual(options["assert_hostname"], "example.test")
        self.assertEqual(options["cert_reqs"], "CERT_REQUIRED")
        self.assertFalse(options["retries"])
        args, kwargs = self.pool.request.call_args
        self.assertEqual(args, ("GET", "/article?q=test"))
        self.assertEqual(kwargs["headers"]["Host"], "example.test")
        self.assertFalse(kwargs["redirect"])
        self.assertFalse(kwargs["retries"])
        self.assertFalse(kwargs["preload_content"])
        self.http.assert_not_called()
        self.response.close.assert_called_once()
        self.pool.close.assert_called_once()

    def test_public_ipv6_destination_supported(self):
        self.dns.return_value = [dns_record(PUBLIC_IPV6)]
        result = self.read_webpage(URL)
        self.assertTrue(result["success"])
        self.assertEqual(self.https.call_args.kwargs["host"], PUBLIC_IPV6)

    def test_public_ipv4_preferred_when_both_available(self):
        self.dns.return_value = [
            dns_record(PUBLIC_IPV6), dns_record(PUBLIC_IPV4)
        ]
        result = self.read_webpage(URL)
        self.assertTrue(result["success"])
        self.assertEqual(self.https.call_args.kwargs["host"], PUBLIC_IPV4)

    def test_http_standard_port_and_pinned_destination(self):
        self.dns.return_value = [dns_record(PUBLIC_IPV4, 80)]
        result = self.read_webpage("http://example.test/")
        self.assertTrue(result["success"])
        self.assertEqual(self.http.call_args.kwargs["host"], PUBLIC_IPV4)
        self.assertEqual(self.http.call_args.kwargs["port"], 80)
        self.https.assert_not_called()

    def test_redirects_rejected_without_reading_body(self):
        self.response.status = 302
        self.response.headers["Location"] = "http://localhost/"
        result = self.read_webpage(URL)
        self.assertFalse(result["success"])
        self.assertIn("Redirección bloqueada", result["content"])
        self.pool.request.assert_called_once()
        self.dns.assert_called_once()
        self.response.stream.assert_not_called()
        self.response.close.assert_called_once()
        self.pool.close.assert_called_once()

    def test_unexpected_http_status_rejected(self):
        self.response.status = 404
        result = self.read_webpage(URL)
        self.assertFalse(result["success"])
        self.response.stream.assert_not_called()

    def test_non_html_content_rejected(self):
        self.response.headers["Content-Type"] = "application/octet-stream"
        result = self.read_webpage(URL)
        self.assertFalse(result["success"])
        self.response.stream.assert_not_called()

    def test_excessive_declared_size_rejected_before_download(self):
        self.response.headers["Content-Length"] = str(MAX_DOWNLOAD + 1)
        result = self.read_webpage(URL)
        self.assertFalse(result["success"])
        self.assertIn("2 MB", result["content"])
        self.response.stream.assert_not_called()

    def test_invalid_content_length_rejected(self):
        self.response.headers["Content-Length"] = "invalid"
        result = self.read_webpage(URL)
        self.assertFalse(result["success"])
        self.response.stream.assert_not_called()

    def test_decoded_stream_limit_without_content_length(self):
        self.response.stream.return_value = [
            b"x" * 8192 for _ in range(MAX_DOWNLOAD // 8192 + 1)
        ]
        result = self.read_webpage(URL)
        self.assertFalse(result["success"])
        self.assertIn("2 MB", result["content"])
        self.response.stream.assert_called_once_with(
            8192, decode_content=True
        )
        self.response.close.assert_called_once()
        self.pool.close.assert_called_once()

    def test_html_cleanup_and_output_limit(self):
        self.response.stream.return_value = [
            b'<html><head><title>Example</title></head><body>'
            b'<nav>Ignore navigation</nav><main>Alpha '
            b'<script>Ignore script</script><style>Ignore style</style>'
            b'<p>Beta Gamma</p></main></body></html>'
        ]
        result = self.read_webpage(URL, max_chars=10)
        self.assertTrue(result["success"])
        self.assertEqual(result["title"], "Example")
        self.assertEqual(result["content"], "Alpha Beta")
        self.assertEqual(result["characters"], len("Alpha Beta Gamma"))

    def test_empty_readable_content_rejected(self):
        self.response.stream.return_value = [
            b"<html><body><main><script>ignored</script></main></body></html>"
        ]
        result = self.read_webpage(URL)
        self.assertFalse(result["success"])

    def test_connection_failure_closes_pool(self):
        self.pool.request.side_effect = web_reader.urllib3.exceptions.HTTPError(
            "simulated network failure"
        )
        result = self.read_webpage(URL)
        self.assertFalse(result["success"])
        self.pool.close.assert_called_once()


if __name__ == "__main__":
    unittest.main()
