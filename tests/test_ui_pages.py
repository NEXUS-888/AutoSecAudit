"""Page-level checks for the dashboard: navigation, the scan form, contrast and copy."""

import json
import re
import tempfile
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from html.parser import HTMLParser
from pathlib import Path

import config
import core.auth as auth
from reports.generator import ReportGenerator
from ui.app import app, scan_jobs, scan_jobs_lock

ROOT = Path(__file__).resolve().parents[1]
TEMPLATES = ROOT / "ui" / "templates"
STATIC = ROOT / "ui" / "static"
EMOJI = re.compile("[\U0001F000-\U0001FAFF\u2600-\u27BF\u2B00-\u2BFF\uFE0F]")


class _Inputs(HTMLParser):
    def __init__(self):
        super().__init__()
        self.tags = []

    def handle_starttag(self, tag, attrs):
        self.tags.append((tag, dict(attrs)))


def _tags(html):
    parser = _Inputs()
    parser.feed(html)
    return parser.tags


class _Pages(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        auth.init_user_db()
        cls.admin = auth.get_user_by_username("admin")

    def setUp(self):
        self.client = app.test_client()
        auth.login_test_client(self.client, self.admin["id"])

    def page(self, path, status=200):
        resp = self.client.get(path)
        self.assertEqual(resp.status_code, status, path)
        return resp.get_data(as_text=True)


class Navigation(_Pages):
    def test_every_signed_in_page_has_the_same_navigation(self):
        for path, status in (("/scanner", 200), ("/history", 200), ("/report/20200101_000000_abcdef", 404)):
            html = self.page(path, status)
            self.assertIn('href="/scanner"', html, path)
            self.assertIn('href="/history"', html, path)
            self.assertIn('id="themeToggle"', html, path)
            self.assertIn(self.admin["username"], html, path)
            logout = re.search(r'<form[^>]*action="/logout".*?</form>', html, re.S)
            self.assertIsNotNone(logout, f"{path} has no sign out")
            self.assertIn('name="csrf_token"', logout.group(0))

    def test_inline_handlers_exist_in_the_global_scope(self):
        """Cancel Scan used to call a function that only existed inside another handler."""
        for path in ("/scanner", "/history", "/login", "/"):
            html = (app.test_client() if path == "/login" else self.client).get(path).get_data(as_text=True)
            code = "\n".join(re.findall(r"<script>(.*?)</script>", html, re.S))
            for src in re.findall(r'<script[^>]*src="/static/([^"?]+)', html):
                code += "\n" + (STATIC / src).read_text(encoding="utf-8")
            for name in set(re.findall(r'\son\w+="\s*(\w+)\(', html)):
                self.assertRegex(code, rf"(?m)^(?:    |        )?function {name}\(|window\.{name}\s*=", f"{path}: {name}()")


class OneRequest(_Pages):
    def test_pages_need_no_other_local_file_to_work(self):
        for path in ("/scanner", "/history", "/login", "/"):
            html = (app.test_client() if path == "/login" else self.client).get(path).get_data(as_text=True)
            for tag, attrs in _tags(html):
                if tag == "script":
                    self.assertNotIn("src", attrs, path)
                self.assertFalse(tag == "link" and "stylesheet" in attrs.get("rel", ""), f"{path}: {attrs.get('href')} blocks the page")

    def test_pages_and_reports_never_contact_another_host(self):
        """The tool works offline, and opening a report must not tell a third party about it."""
        pages = [self.client.get(path).get_data(as_text=True) for path in ("/", "/scanner", "/history", "/connect")]
        pages += [app.test_client().get("/login").get_data(as_text=True), ReportPage().render()]
        for html in pages:
            self.assertIn("data:font/woff2;base64,", html)
            self.assertNotRegex(html, r"@import|url\([\"']?(https?:)?//")
            for tag, attrs in _tags(html):
                if tag in ("link", "script", "img", "iframe", "source"):
                    self.assertNotRegex(attrs.get("href") or attrs.get("src") or "", r"^(https?:)?//", f"<{tag}>")


class SignIn(_Pages):
    def test_the_page_asked_for_opens_after_signing_in(self):
        html = app.test_client().get("/login?next=/history").get_data(as_text=True)
        fields = {a.get("name"): a.get("value") for t, a in _tags(html) if t == "input"}
        self.assertEqual(fields.get("next"), "/history")
        html = app.test_client().get("/login?next=https://evil.example/").get_data(as_text=True)
        self.assertNotIn("evil.example", html)


class ScanForm(_Pages):
    def test_target_from_the_address_bar_is_filled_in_and_escaped(self):
        html = self.page("/dashboard?target=http://127.0.0.1:8080")
        target = next(a for t, a in _tags(html) if a.get("id") == "target")
        self.assertEqual(target["value"], "http://127.0.0.1:8080")
        html = self.page('/dashboard?target="><script>alert(1)</script>')
        self.assertNotIn("<script>alert(1)</script>", html)

    def test_profiles_come_from_the_configuration(self):
        html = self.page("/scanner")
        values = [a["value"] for t, a in _tags(html) if t == "input" and a.get("name") == "profile"]
        self.assertEqual(values, list(config.SCAN_PROFILES))
        for key, profile in config.SCAN_PROFILES.items():
            if profile["plugins"]:
                self.assertIn(f'{len(profile["plugins"])} scanners', html, key)
        from core.engine import Engine
        self.assertIn(f"{Engine(mock_mode=True).load_plugins()} scanners", html)

    def test_mode_choice_keeps_its_values_and_has_one_sentence_each(self):
        html = self.page("/scanner")
        modes = {a["value"]: a["id"] for t, a in _tags(html) if t == "input" and a.get("name") == "mode"}
        self.assertEqual(modes, {"real": "radioReal", "demo": "radioDemo"})

    def test_every_visible_field_has_a_label(self):
        html = self.page("/scanner")
        labelled = set(re.findall(r'<label[^>]*\sfor="([^"]+)"', html))
        for inside in re.findall(r"<label[^>]*>(.*?)</label>", html, re.S):  # a label may also wrap its field
            if re.sub(r"<[^>]+>", "", inside).strip():
                labelled.update(re.findall(r'<input[^>]*\sid="([^"]+)"', inside))
        for tag, attrs in _tags(html):
            if tag in ("input", "select") and attrs.get("type") != "hidden":
                self.assertIn(attrs.get("id"), labelled, attrs)

    def test_recent_scans_show_what_was_scanned(self):
        report = Path(config.REPORTS_DIR) / "scan_29990101_000000_aaaaaa.json"
        report.parent.mkdir(parents=True, exist_ok=True)
        report.write_text(json.dumps({"target": "http://127.0.0.1:8099/shop", "timestamp": "2999-01-01 00:00:00",
                                      "owner": self.admin["id"], "summary": {"total": 3, "critical": 2, "low": 1},
                                      "all_findings": []}), encoding="utf-8")
        self.addCleanup(report.unlink)
        html = self.page("/scanner")
        self.assertIn("http://127.0.0.1:8099/shop", html)
        self.assertIn("/report/29990101_000000_aaaaaa", html)
        self.assertIn("2 critical", html)


class ReportPage(unittest.TestCase):
    def render(self, **finding):
        data = {"target": "http://127.0.0.1:8080", "timestamp": "2026-12-23 10:00:00", "scan_results": [], "summary": {"total": 2},
                "all_findings": [{"id": "A", "title": "Small one", "severity": "LOW"}, {"id": "B", "title": "Big one", "severity": "CRITICAL", **finding}]}
        return ReportGenerator().generate_from_dict(data)

    def test_worst_findings_come_first(self):
        html = self.render()
        self.assertLess(html.index('data-finding-id="B"'), html.index('data-finding-id="A"'))

    def test_text_from_the_scanned_app_never_becomes_html(self):
        html = self.render(description="</script><img src=x onerror=alert(1)>", host="<b>host</b>", references=["javascript:alert(1)"])
        self.assertNotIn("<img src=x", html)
        self.assertNotIn("<b>host</b>", html)
        self.assertNotIn('href="javascript:', html)
        for line in re.findall(r".*innerHTML\s*=.*", html):
            self.assertIn("THEME_ICONS", line)

    def test_a_saved_file_has_its_styles_and_no_server_links(self):
        html = self.render()
        self.assertIn("--accent:", html)
        self.assertNotIn('href="/', html)
        self.assertNotIn('src="/', html)


class ScannerNames(unittest.TestCase):
    def test_every_scanner_has_a_readable_name_in_the_report(self):
        plugins = "".join(p.read_text(encoding="utf-8") for p in (ROOT / "plugins").glob("*.py"))
        names = set(re.findall(r'"tool_name": *"([^"]+)"', plugins)) - {"mock_scanner"}
        self.assertEqual(len(names), 20)
        report = (ROOT / "reports" / "templates" / "report.html").read_text(encoding="utf-8")
        self.assertEqual([n for n in sorted(names) if f"'{n}': '" not in report], [])


class PdfReport(unittest.TestCase):
    def test_text_that_looks_like_markup_is_printed_as_text(self):
        """ReportLab reads tags in a paragraph, and an app under test can answer with anything."""
        finding = {"id": "1", "title": "<font color=red>x</b> & <img src=x>", "severity": "odd", "confidence": None, "endpoint": "/a?<b>",
                   "param": "<para>", "evidence": "</font><b>" + "A" * 4000, "description": "d" * 9000, "remediation": "r\n" * 400}
        with tempfile.TemporaryDirectory() as folder:
            for findings in ([finding], [dict(finding, evidence="")], []):
                path = ReportGenerator().generate_pdf({"target": "http://x/<b>&", "auth_status": "<i>", "all_findings": findings}, f"{folder}/r.pdf")
                self.assertTrue(Path(path).read_bytes().startswith(b"%PDF-"))


class History(_Pages):
    def test_one_app_can_be_picked_and_rows_carry_what_the_chart_reads(self):
        for number, target in enumerate(("http://127.0.0.1:8080", "http://localhost:3000", "HTTP://localhost:3000")):
            report = Path(config.REPORTS_DIR) / f"scan_2999010{number + 1}_000000_bbbbbb.json"
            report.parent.mkdir(parents=True, exist_ok=True)
            report.write_text(json.dumps({"target": target, "timestamp": f"2999-01-0{number + 1} 00:00:00", "owner": self.admin["id"],
                                          "summary": {"total": 3, "critical": 2, "low": 1}, "all_findings": []}), encoding="utf-8")
            self.addCleanup(report.unlink)
        html = self.page("/history")
        options = [a.get("value") for t, a in _tags(html) if t == "option"]
        self.assertEqual(options[0], "")
        self.assertIn("http://127.0.0.1:8080", options)
        self.assertIn("http://localhost:3000", options)
        self.assertIn("HTTP://localhost:3000", options, "the filter compares exact text, so each spelling needs its own entry")
        row = next(a for t, a in _tags(html) if t == "tr" and a.get("data-id") == "29990102_000000_bbbbbb")
        self.assertEqual((row["data-target"], row["data-total"], row["data-critical"], row["data-low"]), ("http://localhost:3000", "3", "2", "1"))


class RepeatedRequest(_Pages):
    def setUp(self):
        super().setUp()
        with scan_jobs_lock:  # unfinished jobs from other test modules would take the two slots
            scan_jobs.clear()

    def tearDown(self):
        """Let the scans end: only two may run at once, so leftovers would block the next test."""
        deadline = time.time() + 30
        while time.time() < deadline and any(j["status"] not in ("done", "error", "cancelled") for j in list(scan_jobs.values())):
            time.sleep(0.05)

    def test_a_repeated_request_does_not_start_a_second_scan(self):
        csrf = app.config.get("WTF_CSRF_ENABLED", True)
        app.config["WTF_CSRF_ENABLED"] = False
        self.addCleanup(app.config.__setitem__, "WTF_CSRF_ENABLED", csrf)
        form = {"target": "http://127.0.0.1:8080", "mode": "demo", "profile": "recon", "request_id": "same-one"}
        first = self.client.post("/scan/async", data=form).get_json()
        again = self.client.post("/scan/async", data=form).get_json()
        other = self.client.post("/scan/async", data={**form, "request_id": "another"}).get_json()
        self.assertEqual(first["scan_id"], again["scan_id"])
        self.assertNotEqual(first["scan_id"], other["scan_id"])

    def test_two_copies_arriving_together_start_one_scan(self):
        csrf = app.config.get("WTF_CSRF_ENABLED", True)
        app.config["WTF_CSRF_ENABLED"] = False
        self.addCleanup(app.config.__setitem__, "WTF_CSRF_ENABLED", csrf)
        ready = threading.Barrier(4)

        def start(_):
            client = app.test_client()
            auth.login_test_client(client, self.admin["id"])
            ready.wait(10)
            return client.post("/scan/async", data={"target": "http://127.0.0.1:8080", "mode": "demo", "profile": "recon",
                                                    "request_id": "together"}).get_json().get("scan_id")

        with ThreadPoolExecutor(4) as pool:
            ids = set(pool.map(start, range(4)))
        self.assertEqual(len(ids), 1)
        self.assertNotIn(None, ids)


class LocalTargets(_Pages):
    def test_only_the_fixed_local_ports_are_checked(self):
        rows = self.client.get("/api/local-targets?target=http://10.0.0.5:22").get_json()["targets"]
        self.assertEqual({r["url"] for r in rows}, {"http://127.0.0.1:8080", "http://127.0.0.1:8081",
                                                    "http://127.0.0.1:8082", "http://localhost:3000"})
        self.assertTrue(all(isinstance(r["running"], bool) for r in rows))

    def test_sign_in_is_required(self):
        self.assertEqual(app.test_client().get("/api/local-targets").status_code, 401)

    def test_ports_match_the_launchers(self):
        import sys
        sys.path.insert(0, str(ROOT / "tools"))
        import launcher
        from ui.app import LOCAL_TARGETS
        ours = {t["port"] for t in LOCAL_TARGETS}
        self.assertEqual(ours, {s.port for k, s in launcher.SERVICES.items() if k != "website"})


def _luminance(hex_color):
    channels = [int(hex_color[i:i + 2], 16) / 255 for i in (1, 3, 5)]
    linear = [c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4 for c in channels]
    return 0.2126 * linear[0] + 0.7152 * linear[1] + 0.0722 * linear[2]


def contrast(a, b):
    hi, lo = sorted((_luminance(a), _luminance(b)), reverse=True)
    return (hi + 0.05) / (lo + 0.05)


class Styles(unittest.TestCase):
    def _theme(self, selector):
        css = (STATIC / "css" / "app.css").read_text(encoding="utf-8")
        block = css[css.index(selector + " {"):]
        return dict(re.findall(r"--([\w-]+):\s*(#[0-9a-fA-F]{6})\b", block[:block.index("}")]))

    def test_text_is_readable_in_both_themes(self):
        for selector in (":root", '[data-theme="light"]'):
            t = self._theme(selector)
            for text in ("text", "text-2", "text-3", "accent-text", "critical", "high", "medium", "low", "info"):
                for surface in ("bg", "surface", "raised"):
                    ratio = contrast(t[text], t[surface])
                    self.assertGreaterEqual(ratio, 4.5, f"{selector} --{text} on --{surface} is {ratio:.2f}")
            self.assertGreaterEqual(contrast(t["on-accent"], t["accent"]), 4.5, selector)

    def test_no_emoji_or_gradient_text(self):
        files = [*TEMPLATES.glob("*.html"), ROOT / "reports" / "templates" / "report.html",
                 *(STATIC / "js").glob("*.js"), *(STATIC / "css").glob("*.css")]
        for path in files:
            text = path.read_text(encoding="utf-8")
            self.assertEqual(sorted(set(EMOJI.findall(text))), [], path.name)
            self.assertNotRegex(text, r"background-clip:\s*text", path.name)

    def test_page_markup_lives_in_templates(self):
        source = (ROOT / "ui" / "app.py").read_text(encoding="utf-8")
        self.assertNotIn("<!DOCTYPE html>", source)


class LandingClaims(unittest.TestCase):
    def test_no_unverifiable_or_raw_content(self):
        html = app.test_client().get("/").get_data(as_text=True)
        text = re.sub(r"<(script|style).*?</\1>", " ", html, flags=re.S)
        for wrong in ("CVE-2021-99999", "$\\Delta", "$k", "0 hallucinations", "100% verified", "97.9", "64.8s", "2.84x", "SQLMap"):
            self.assertNotIn(wrong, text)
        self.assertRegex(text, r"\b20\b")


if __name__ == "__main__":
    unittest.main()
