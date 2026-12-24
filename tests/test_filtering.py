"""Filtering the findings of a report by severity, danger, text and status."""

import re
import unittest

from core.engine import Engine
from reports.generator import ReportGenerator


class ReportFilters(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        engine = Engine(mock_mode=True)
        engine.load_plugins()
        engine.set_target("http://localhost:3000")
        engine.run_plugins()
        data = engine.generate_report().to_dict()
        cls.html = ReportGenerator().generate_from_dict(data)

    def test_there_is_one_button_for_each_severity(self):
        self.assertIn('id="filterBar"', self.html)
        for level in ("all", "critical", "high", "medium", "low", "info"):
            self.assertEqual(self.html.count(f'data-filter-severity="{level}"'), 1, level)

    def test_button_counts_add_up_to_all_findings(self):
        counts = {level: int(n) for level, n in re.findall(
            r'data-filter-severity="(\w+)".*?<span class="count">(\d+)</span>', self.html, re.S)}
        total = counts.pop("all")
        self.assertEqual(total, sum(counts.values()))
        self.assertEqual(total, self.html.count("data-finding-id="))

    def test_findings_carry_what_the_filters_read(self):
        for tag in re.findall(r'<article class="finding[^>]*>', self.html):
            for name in ("data-severity=", "data-tool=", "data-confidence=", "data-title=", "data-danger=", "data-triaged="):
                self.assertIn(name, tag)

    def test_the_filters_stay_in_reach(self):
        self.assertIn('id="findingSearch"', self.html)
        self.assertIn('id="filterCount"', self.html)
        self.assertRegex(self.html, r"\.filters\s*\{[^}]*position:\s*sticky")


if __name__ == "__main__":
    unittest.main()
