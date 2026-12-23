"""Every finding gets an explanation and a fix that are about that flaw, in short plain words."""

import re
import unittest

from core.models import Finding, VulnType
from intelligence.correlator import Correlator
from intelligence.danger_engine import analyze_real_danger
from intelligence.explanations import EXPLANATIONS, GENERIC
from intelligence.remediation import enrich_with_remediation

# Title and type of findings from real scans of the two testbeds and Juice Shop, with a word the explanation must use
REAL = [
    ("ssti", "Server-Side Template Injection (/search?q=<payload>)", "template"),
    ("secret_exposure", "Exposed Sensitive File: /.env", "secret"),
    ("idor", "Broken Object Level Authorization (IDOR) at /api/users/2", "record"),
    ("path_traversal", "Local File Inclusion / Path Traversal (/view?file=<payload>)", "file"),
    ("auth", "Exposed Admin Panel: /admin", "admin"),
    ("auth", "Weak password accepted during registration", "password"),
    ("open_redirect", "Open Redirect via Parameter 'next' at /redirect", "link"),
    ("command_injection", "OS Command Injection (/api/exec (JSON body: command.args))", "command"),
    ("csrf", "Missing Anti-CSRF Token in State-Changing Form at /login", "form"),
    ("misconfig", "Missing security header: Strict-Transport-Security", "https"),
    ("misconfig", "Missing Security Header: X-Content-Type-Options", "nosniff"),
    ("misconfig", "Missing security header: X-Frame-Options", "frame"),
    ("misconfig", "Missing Security Header: Content-Security-Policy", "script"),
    ("misconfig", "Missing Security Header: X-XSS-Protection", "old browsers"),
    ("misconfig", "Missing security header: Referrer-Policy", "address"),
    ("misconfig", "Missing security header: Permissions-Policy", "camera"),
    ("misconfig", "Information disclosure: Server", "version"),
    ("misconfig", "Dangerous HTTP methods enabled", "method"),
    ("misconfig", "Exposed sensitive file: API documentation", "documentation"),
    ("ssrf", "Server-Side Request Forgery (/fetch?url=<url>)", "server"),
    ("xss", "Reflected XSS (/search?q=<payload>)", "script"),
    ("port_scan", "Open Port 8080/tcp - http-proxy", "port"),
    ("sqli", "SQL Injection – Error-Based (/search?q=<payload>)", "database"),
    ("sqli", "SQL Injection – Login Bypass (/login)", "without a password"),
    ("insecure_cookie", "Insecure session cookie: session_id (missing HttpOnly, SameSite)", "cookie"),
    ("csrf", "Session Cookie Missing SameSite Flag at /", "cookie"),
    ("api_abuse", "API Documentation Exposed: /openapi.json", "documentation"),
    ("api_abuse", "Broken Function-Level Authorization (/api/v1/_debug)", "permission"),
    ("api_abuse", "Mass Assignment – privilege field accepted on /api/Users", "field"),
    ("api_abuse", "Missing rate limiting on /api/login", "requests"),
    ("graphql_introspection", "GraphQL Introspection Enabled", "schema"),
    ("cors", "Wildcard CORS Origin at /api/", "website"),
    ("dir_brute", "Directory Listing Enabled: /ftp", "folder"),
    ("dir_brute", "Debug Endpoint Accessible: /metrics", "debug"),
    ("dir_brute", "Standard Web File: /robots.txt (Informational)", "nothing to fix"),
]


def _text(danger):
    return " ".join(str(danger[k]) for k in ("headline", "what_is_broken", "what_attacker_can_do", "business_impact", "how_to_fix"))


class Explanations(unittest.TestCase):
    def test_real_findings_are_explained_as_what_they_are(self):
        for vuln_type, title, word in REAL:
            with self.subTest(title=title):
                danger = analyze_real_danger({"title": title, "vuln_type": vuln_type})
                self.assertNotEqual(danger["headline"], GENERIC.headline)
                self.assertIn(word, _text(danger).lower())

    def test_access_control_is_not_described_as_a_login_problem(self):
        text = _text(analyze_real_danger({"title": "Broken Object Level Authorization (IDOR) at /api/users/2", "vuln_type": "idor"}))
        self.assertNotRegex(text.lower(), r"brute|login|token")

    def test_every_flaw_type_is_covered(self):
        for kind in VulnType:
            if kind is not VulnType.GENERIC:
                self.assertNotEqual(analyze_real_danger({"title": "Finding", "vuln_type": kind.value})["headline"], GENERIC.headline, kind)

    def test_type_is_worked_out_from_the_title_when_missing(self):
        self.assertIn("database", _text(analyze_real_danger({"title": "SQL Injection in search"})).lower())
        self.assertIn("sign", _text(analyze_real_danger({"title": "Authentication Token Signature Weakness"})).lower())

    def test_text_is_short_plain_and_makes_no_claims_about_severity_or_time(self):
        for e in EXPLANATIONS + [GENERIC]:
            with self.subTest(headline=e.headline):
                self.assertLessEqual(len(e.headline), 48)
                self.assertFalse(e.headline.endswith("."))
                for text in (e.broken, e.attacker, e.fix):
                    self.assertLessEqual(len(text), 190, text)
                    self.assertTrue(text.endswith("."), text)
                self.assertLessEqual(len(e.impact), 60)
                joined = " ".join((e.headline, e.broken, e.attacker, e.impact, e.fix))
                self.assertNotRegex(joined, r"[—!]|\b\d+ ?(?:-\d+ )?minutes?\b")
                self.assertNotRegex(joined.lower(), r"critical|high risk|medium risk|hazard|blueprint|exfiltrat|leverag|malicious actor")


class FixAdvice(unittest.TestCase):
    def fix(self, vuln_type, title, remediation=None):
        f = Finding(id="1", title=title, severity="Low", host="h", port=80, description="", raw_output="",
                    tool_name="misconfig_scanner", vuln_type=vuln_type, remediation=remediation)
        return enrich_with_remediation([f])[0].remediation

    def test_missing_header_advice_names_that_header(self):
        for name in ("Strict-Transport-Security", "Content-Security-Policy", "X-Frame-Options", "Referrer-Policy", "Permissions-Policy", "X-Content-Type-Options"):
            advice = self.fix("misconfig", f"Missing security header: {name}")
            self.assertIn(name, advice)
            self.assertNotIn("X-Powered-By", advice)

    def test_a_bare_keyword_is_not_advice(self):
        self.assertIn("Content-Security-Policy", self.fix("misconfig", "Missing Security Header: Content-Security-Policy", "misconfig"))

    def test_advice_matches_the_flaw(self):
        self.assertNotIn("rate limit", self.fix("api_abuse", "Broken Function-Level Authorization (/api/v1/_debug)").lower())
        self.assertIn("port", self.fix("port_scan", "Open Port 8080/tcp - http-proxy").lower())
        self.assertIn("HttpOnly", self.fix("insecure_cookie", "Insecure session cookie: sid (missing HttpOnly)"))

    def test_advice_written_by_a_scanner_is_kept(self):
        self.assertEqual(self.fix("ssti", "Server-Side Template Injection", "Treat user input as data."), "Treat user input as data.")


class Severity(unittest.TestCase):
    def test_informational_findings_stay_informational(self):
        f = Finding(id="1", title="Standard Web File: /robots.txt (Informational)", severity="Info", host="h", port=80, description="",
                    raw_output="", tool_name="DirBrute", vuln_type="dir_brute", endpoint="/robots.txt", method="GET")
        self.assertEqual(Correlator().merge_canonical([f])[0].severity, "Info")


if __name__ == "__main__":
    unittest.main()
