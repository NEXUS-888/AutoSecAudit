"""The report page: sections, the list of findings and the reader next to it."""

import re
import unittest
from pathlib import Path

from reports.generator import ReportGenerator

TEMPLATE = Path(__file__).resolve().parents[1] / "reports" / "templates" / "report.html"
FINDINGS = [
    {"id": "LOW-1", "title": "Missing header", "severity": "LOW", "endpoint": "/", "method": "GET"},
    {"id": "SQL-1", "title": "SQL injection, login bypass", "severity": "CRITICAL", "confidence": "medium", "host": "127.0.0.1", "port": 8080,
     "endpoint": "/login", "method": "POST", "param": "username", "evidence": "HTTP 302 Location: /dashboard", "vuln_type": "sqli"},
    {"id": "SQL-2", "title": "SQL injection in search", "severity": "CRITICAL", "confidence": "high", "endpoint": "/search", "method": "GET"},
    {"id": "PORT-1", "title": "Open port", "severity": "INFO", "host": "127.0.0.1", "port": 8080, "endpoint": "8080/tcp", "method": "TCP"},
]


def render(findings=FINDINGS, **overrides):
    data = {"target": "http://127.0.0.1:8080", "timestamp": "2026-12-23 10:00:00", "scan_results": [],
            "summary": {"total": len(findings), "critical": 2, "low": 1, "info": 1}, "all_findings": [dict(f) for f in findings]}
    return ReportGenerator().generate_from_dict({**data, **overrides})


class Sections(unittest.TestCase):
    def test_every_tab_opens_a_section_that_exists(self):
        html = render()
        tabs = re.findall(r'<a[^>]*href="#([\w-]+)"[^>]*data-tab', html)
        self.assertEqual(tabs, ["overview", "findings", "scanners"])
        for name in tabs:
            self.assertEqual(len(re.findall(rf'<section[^>]*id="{name}"[^>]*data-panel', html)), 1, name)

    def test_changes_have_a_tab_only_when_there_is_an_earlier_scan(self):
        delta = {"summary": {"new_count": 1, "fixed_count": 0, "unchanged_count": 3}, "new_issues": [FINDINGS[1]], "fixed_issues": []}
        self.assertIn('href="#changes"', render(delta=delta))
        self.assertNotIn('href="#changes"', render())

    def test_an_empty_report_says_what_that_means(self):
        html = render(findings=[], summary={"total": 0})
        self.assertIn("does not prove the app is safe", html)


class Reader(unittest.TestCase):
    def test_each_finding_is_written_out_once_and_has_one_row_that_opens_it(self):
        html = render()
        self.assertEqual(html.count("data-finding-id="), len(FINDINGS))
        for index in range(len(FINDINGS)):
            self.assertEqual(html.count(f'id="finding-{index}"'), 1)
            self.assertEqual(len(re.findall(rf'<a class="finding-row[^>]*href="#finding-{index}"', html)), 1)
        self.assertNotIn("findings-table", html)

    def test_worst_and_surest_findings_come_first(self):
        order = re.findall(r'data-finding-id="([^"]+)"', render())
        self.assertEqual(order, ["SQL-2", "SQL-1", "LOW-1", "PORT-1"])

    def test_a_finding_shows_the_request_and_the_answer_that_proves_it(self):
        html = render()
        article = html[html.index('data-finding-id="SQL-1"'):]
        article = article[:article.index("</article>")]
        self.assertIn("POST /login", article)
        self.assertIn("username", article)
        self.assertIn("HTTP 302 Location: /dashboard", article)
        self.assertNotIn("TCP 8080/tcp", html)

    def test_the_reader_has_previous_next_and_a_way_back(self):
        html = render()
        for name in ("readerPrev", "readerNext", "readerCount", "readerBack"):
            self.assertIn(f'id="{name}"', html)
        self.assertIn("ArrowDown", html)

    def test_code_ticket_and_prompt_data_is_included(self):
        html = render()
        for key in ('"title":', '"recipes":', '"dev_ticket":', '"danger":'):
            self.assertIn(key, html)

    def test_printing_shows_every_finding(self):
        css = TEMPLATE.read_text(encoding="utf-8")
        block = css[css.index("@media print"):]
        block = block[:block.index("\n        }\n")]
        self.assertRegex(block, r"\.finding[^{]*\{[^}]*display:\s*block !important")


if __name__ == "__main__":
    unittest.main()
