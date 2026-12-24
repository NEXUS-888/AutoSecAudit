"""Test dark/light mode toggle feature."""
import re
import sys
sys.path.insert(0, ".")

print("=" * 50)
print("TESTING: Feature 8 - Dark/Light Mode Toggle")
print("=" * 50)

from ui.app import app

# Test 1: Home page has theme toggle
with app.test_client() as client:
    resp = client.get("/")
    html = resp.data.decode("utf-8")
    assert "themeToggle" in html, "Should have theme toggle button"
    assert "toggleTheme" in html, "Should have toggleTheme function"
    assert "themeIcon" in html, "Should have theme icon SVG"
    print("[PASS] Home page has theme toggle button and JS")

# Test 2: Light theme CSS variables exist
    assert 'data-theme="light"' in html, "Should have [data-theme=light] CSS"
    light = html[html.index('[data-theme="light"] {'):]
    tokens = dict(re.findall(r"--([\w-]+):\s*#([0-9a-f]{6})", light[:light.index("}")]))
    assert int(tokens["bg"][:2], 16) > 0xE0, "Light theme should have light background"
    assert int(tokens["text"][:2], 16) < 0x40, "Light theme should have dark text color"
    print("[PASS] Light theme CSS variables defined")

# Test 3: Theme persists via localStorage
    assert "localStorage" in html, "Should use localStorage for persistence"
    assert "autosec-theme" in html, "Should use 'autosec-theme' key"
    print("[PASS] Theme persists via localStorage")

# Test 4: History page also has theme toggle
    import core.auth as auth
    admin = auth.get_user_by_username("admin")
    if not admin:
        auth.init_user_db()
        admin = auth.get_user_by_username("admin")
    auth.login_test_client(client, admin["id"])

    resp = client.get("/history")
    html = resp.data.decode("utf-8")
    assert "themeToggle" in html or "toggleTheme" in html, "History page should have theme toggle"
    assert 'data-theme="light"' in html, "History should have light theme CSS"
    print("[PASS] History page also supports theme toggle")

# Test 5: Icon switches between sun and moon
with app.test_client() as client:
    resp = client.get("/")
    html = resp.data.decode("utf-8")
    assert "M21 12.79A9 9 0 1 1 11.21 3" in html, "Should have moon icon SVG path"
    assert 'r="5"' in html, "Should have sun icon circle"
    print("[PASS] Sun (dark mode) and moon (light mode) icons are present")

# Test 6: pages take every color from the theme, so nothing stays dark in the light theme
from pathlib import Path
for page in [*Path("ui/templates").glob("*.html"), Path("reports/templates/report.html")]:
    # the print rules of the report set their own light colors
    source = re.sub(r"@media print \{.*?\n        \}\n", "", page.read_text(encoding="utf-8"), flags=re.S)
    assert not re.findall(r"#[0-9a-fA-F]{3,8}\b(?=[;,)\s])", source), f"{page.name} sets a color outside the theme"
print("[PASS] Pages take their colors from the theme")

# Test 7: PDF Generation and Safe Download Headers
import os
import json
import config
from reports.generator import ReportGenerator
from ui.app import _resolve_report_data

generator = ReportGenerator()
sample_report = {
    "target": "http://localhost:3000",
    "timestamp": "2026-08-31 19:20:31",
    "summary": {"total": 2, "critical": 1, "high": 1, "medium": 0, "low": 0},
    "all_findings": [
        {
            "id": "SEC-01",
            "title": "SQL Injection",
            "severity": "critical",
            "tool_name": "SQLiScanner",
            "owasp_tag": "A03:2021-Injection",
            "cwe_id": "CWE-89",
            "description": "SQL injection in query parameter.\nPayload: ' OR 1=1--",
            "remediation": "Use parameterized queries."
        }
    ]
}

sample_json_path = f"{config.REPORTS_DIR}/scan_test_theme_sample.json"
with open(sample_json_path, "w", encoding="utf-8") as f:
    json.dump(sample_report, f)

with app.test_client() as client:
    admin = auth.get_user_by_username("admin")
    if not admin:
        auth.init_user_db()
        admin = auth.get_user_by_username("admin")
    auth.login_test_client(client, admin["id"])

    resp = client.get("/download_pdf/test_theme_sample")
    assert resp.status_code == 200, f"Expected 200, got {resp.status_code}"
    assert "application/pdf" in resp.headers.get("Content-Type", ""), "MIME type must be application/pdf"
    assert "attachment" in resp.headers.get("Content-Disposition", ""), "Must be attachment"
    assert "report_test_theme_sample.pdf" in resp.headers.get("Content-Disposition", "")
    assert resp.headers.get("X-Content-Type-Options") == "nosniff", "Must enforce nosniff"
    assert resp.data.startswith(b"%PDF-"), "Must be valid PDF binary"
    print("[PASS] PDF generation and safe download headers verified")

for p in [sample_json_path, f"{config.REPORTS_DIR}/report_test_theme_sample.pdf"]:
    if os.path.exists(p):
        try:
            os.remove(p)
        except OSError:
            pass

print()
print("=" * 50)
print("ALL TESTS PASSED")
print("=" * 50)
