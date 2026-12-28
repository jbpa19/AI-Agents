"""Tests of observable documentary quality metadata; no network involved."""
import unittest
from tools.research_source_quality import assess_source_quality as assess, format_source_quality

def sources(*records):
    return [{"id":f"S{i}", "title":"Source","url":url,"read":read,"content":text}
            for i,(url,read,text) in enumerate(records,1)]


class TestSourceQuality(unittest.TestCase):
    def test_read_vs_search_description(self):
        data = sources(("https://a.test",True,"Page"),("https://b.test",False,"Snippet"))
        result = assess(data)
        self.assertEqual(result["read_count"],1)
        self.assertEqual(result["read_with_text"],1)
        self.assertEqual(result["distinct_read_hosts"],1)
        self.assertIn("página no leída",format_source_quality(data))

    def test_read_with_no_useful_text(self):
        result = assess(sources(("https://a.test",True," \t ")))
        self.assertEqual(result["read_count"],1)
        self.assertEqual(result["read_with_text"],0)
        self.assertEqual(result["distinct_read_hosts"],0)

    def test_distinct_hosts_not_independence(self):
        data = sources(("https://a.test",True,"A"),("https://b.test",True,"B"))
        self.assertEqual(assess(data)["distinct_read_hosts"],2)
        self.assertIn("diversidad de hosts no acreditan fiabilidad",format_source_quality(data))

    def test_same_host_across_paths_and_schemes(self):
        data = sources(("https://a.test/path",True,"A"),("http://A.TEST:80/other",True,"B"))
        result = assess(data)
        self.assertEqual(result["distinct_read_hosts"],1)
        self.assertEqual(result["same_host_groups"],[("S1","S2")])

    def test_trailing_dot_normalized(self):
        data = sources(("https://a.test./",True,"A"),("https://a.test/",True,"B"))
        self.assertEqual(assess(data)["same_host_groups"],[("S1","S2")])

    def test_subdomains_not_assumed_same_publisher(self):
        data = sources(("https://a.example.test",True,"A"),("https://b.example.test",True,"B"))
        self.assertEqual(assess(data)["distinct_read_hosts"],2)
        self.assertEqual(assess(data)["same_host_groups"],[])

    def test_idna_host_normalized(self):
        data = sources(("https://bücher.test",True,"A"),("https://xn--bcher-kva.test",True,"B"))
        self.assertEqual(assess(data)["same_host_groups"],[("S1","S2")])

    def test_same_excerpt_whitespace_normalized(self):
        data = sources(("https://a.test",True,"Alpha  beta"),("https://b.test",True,"Alpha\nbeta"))
        self.assertEqual(assess(data)["same_excerpt_groups"],[("S1","S2")])
        self.assertIn("no implica documentos completos idénticos",format_source_quality(data))

    def test_case_difference_not_identical_excerpt(self):
        data = sources(("https://a.test",True,"Value A"),("https://b.test",True,"Value a"))
        self.assertEqual(assess(data)["same_excerpt_groups"],[])

    def test_description_not_counted_as_duplicate_excerpt(self):
        data = sources(("https://a.test",True,"Same"),("https://a.test/2",False,"Same"))
        result = assess(data)
        self.assertEqual(result["same_host_groups"],[])
        self.assertEqual(result["same_excerpt_groups"],[])

    def test_cap_is_possible_truncation_not_completeness(self):
        data = sources(("https://a.test",True,"x"*4000),("https://b.test",True,"short"))
        result = assess(data)
        self.assertTrue(result["sources"][0]["at_limit"])
        self.assertFalse(result["sources"][1]["at_limit"])
        self.assertIn("posible recorte",format_source_quality(data))
        self.assertIn("integridad del documento completo",format_source_quality(data))

    def test_http_https_labels_only(self):
        data = sources(("https://a.test",True,"A"),("http://b.test",True,"B"))
        self.assertEqual([r["scheme"] for r in assess(data)["sources"]],["https","http"])
        self.assertIn("HTTPS y diversidad de hosts no acreditan fiabilidad",format_source_quality(data))

    def test_invalid_origin_not_counted(self):
        for url in ("https://", "ftp://a.test", "https://user@a.test", "https://a.test:bad",
                    "https://a.test:99999", "https://[bad", "https://a.test\n/", "https://a..test", "https://%65vil.test", "https://a.test\\evil", "https://."):
            with self.subTest(url=url):
                result = assess(sources((url,True,"A")))
                self.assertEqual(result["distinct_read_hosts"],0)
                self.assertEqual(result["sources"][0]["scheme"],"unknown")

    def test_diagnostic_does_not_echo_untrusted_fields(self):
        data = sources(("https://secret.test/private",True,"PRIVATE TEXT"))
        data[0]["title"]="PRIVATE TITLE"
        report = format_source_quality(data)
        self.assertNotIn("PRIVATE",report)
        self.assertNotIn("secret.test",report)
        self.assertIn("sin puntuación de confianza",report)

    def test_invalid_snapshot_rejected(self):
        for value in ([], [{}], sources(*[("https://a.test",True,"A")]*4),
                      sources(("https://a.test",True,"x"*4001))):
            with self.subTest(value_type=type(value)), self.assertRaises(ValueError):
                assess(value)

    def test_invalid_read_flag_rejected(self):
        data=sources(("https://a.test",1,"A"))
        with self.assertRaises(ValueError):
            assess(data)

    def test_no_authority_from_domain_suffix(self):
        report = format_source_quality(sources(("https://a.gov",True,"Text")))
        self.assertIn("Autoría, fecha, revisión editorial, independencia",report)
        self.assertNotIn("confianza alta",report)
