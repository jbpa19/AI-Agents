"""Regression tests for conservative EVM numeric review."""
import unittest
from decimal import Decimal
from tools.research_numeric_review import compare_numeric_evidence as compare, format_numeric_review

def sources(*texts):
    return [{"id":f"S{i}", "title":"Source", "url":f"https://example.test/{i}",
             "read":True,"content":text} for i,text in enumerate(texts,1)]


class TestNumericReview(unittest.TestCase):
    def test_distinct_cost_index_values(self):
        comparable, differences, ambiguous = compare(sources("CPI = 0.90.", "CPI: 1.10."))
        self.assertEqual(comparable, ["CPI"])
        self.assertEqual(differences, [("CPI", [("S1", Decimal("0.90")), ("S2", Decimal("1.10"))])])
        self.assertEqual(ambiguous, [])

    def test_equivalent_decimal_representations(self):
        self.assertEqual(compare(sources("CPI=1.0", "CPI=1.00")), (["CPI"], [], []))

    def test_schedule_index(self):
        self.assertEqual(compare(sources("spi: 0.8;", "SPI=0.9"))[1][0][0], "SPI")

    def test_two_metrics_separately(self):
        data = sources("CPI=0.9; SPI=1.1.", "CPI=0.9; SPI=1.2.")
        self.assertEqual(compare(data)[0], ["CPI", "SPI"])
        self.assertEqual([m for m,_ in compare(data)[1]], ["SPI"])

    def test_no_cross_metric_comparison(self):
        self.assertEqual(compare(sources("CPI=0.9", "SPI=1.5")), ([], [], []))

    def test_unread_snippets_excluded(self):
        data = sources("CPI=0.9", "CPI=1.1")
        data[1]["read"] = False
        self.assertEqual(compare(data), ([], [], []))

    def test_duplicate_urls_excluded(self):
        data = sources("CPI=0.9", "CPI=1.1")
        data[1]["url"] = data[0]["url"]
        self.assertEqual(compare(data), ([], [], []))

    def test_ambiguous_source_excluded(self):
        data = sources("CPI=0.9; CPI=1.0.", "CPI=1.2.")
        self.assertEqual(compare(data), ([], [], [("S1","CPI")]))

    def test_repeated_equal_value_not_ambiguous(self):
        self.assertEqual(compare(sources("CPI=1; CPI=1.00.", "CPI=1.1"))[0], ["CPI"])

    def test_ambiguous_third_source_not_used(self):
        data = sources("CPI=0.9; CPI=1.", "CPI=1.2.", "CPI=1.3.")
        self.assertEqual([x[0] for x in compare(data)[1][0][1]], ["S2","S3"])

    def test_unsupported_formats_not_partially_parsed(self):
        for text in ("CPI=1,25", "CPI=1.25%", "CPI=1.2e3", "CPI=1.2.3", "CPI=-1.2",
                     "CPI=1.1234567", "CPI=1234567", "CPI=1.2 USD", "CPI=1.2 million", "CPI=1/2"):
            with self.subTest(text=text):
                self.assertEqual(compare(sources(text, "CPI=0.9")), ([], [], []))

    def test_embedded_metric_not_matched(self):
        for text in ("XCPI=1", "non-CPI=1", "https://example.test/CPI=1", "éCPI=1"):
            with self.subTest(text=text):
                self.assertEqual(compare(sources(text, "CPI=0.9")), ([], [], []))

    def test_truncated_terminal_number_not_used(self):
        for suffix in (" CPI=1.2", " CPI=1."):
            text = "x" * (4000-len(suffix)) + suffix
            self.assertEqual(compare(sources(text, "CPI=0.9")), ([], [], []))

    def test_complete_earlier_number_in_long_source(self):
        text = "CPI=1.2; " + "x" * (4000-len("CPI=1.2; "))
        self.assertTrue(compare(sources(text, "CPI=0.9"))[1])

    def test_report_explicitly_labels_candidate_and_limitations(self):
        report = format_numeric_review(sources("CPI=0.9", "CPI=1.1"))
        self.assertIn("NO CONTRADICCIÓN CONFIRMADA", report)
        self.assertIn("[S1] 0.9; [S2] 1.1", report)
        self.assertIn("no certifica", report)
        self.assertIn("proyecto, período o contexto", report)

    def test_no_difference_does_not_imply_truth(self):
        report = format_numeric_review(sources("CPI=1", "CPI=1.0"))
        self.assertIn("no demuestra acuerdo ni exactitud", report)

    def test_invalid_snapshot_rejected(self):
        for data in ([], sources("a","b","c","d"), [{"id":"S1","read":1,"content":"CPI=1","url":"x"}]):
            with self.subTest(data=data), self.assertRaises(ValueError):
                compare(data)

    def test_no_unsupported_currency_metrics(self):
        self.assertEqual(compare(sources("CV=100; EAC=300", "CV=50; EAC=400")), ([], [], []))
