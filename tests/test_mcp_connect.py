"""The MCP server as an AI assistant uses it, and the page that connects one."""

import base64
import json
import os
import subprocess
import sys
import unittest
import urllib.parse
from pathlib import Path
from unittest.mock import patch

from flask import Flask, make_response

import config
import core.auth as auth
from core.mcp_setup import server_command, setup_for_clients
from mcp_server import TOOLS_MANIFEST, VERIFIABLE, handle_get_findings, handle_scan, handle_verify_fix
from testbed.testsupport import run_fixture_server
from ui.app import app

ROOT = Path(__file__).resolve().parents[1]


class RealByDefault(unittest.TestCase):
    def test_scan_is_real_unless_demo_is_asked_for(self):
        with patch("core.pipeline.run_scan_pipeline", side_effect=ValueError("stop here")) as run:
            handle_scan({"target": "http://127.0.0.1:8099"})
            handle_scan({"target": "http://127.0.0.1:8099", "mock": True})
        self.assertEqual([call.args[0].mock_mode for call in run.call_args_list], [False, True])

    def test_tool_description_says_so(self):
        scan = next(t for t in TOOLS_MANIFEST if t["name"] == "autosec_scan")
        self.assertIs(scan["inputSchema"]["properties"]["mock"]["default"], False)


class AnswerSize(unittest.TestCase):
    """An assistant refuses very long answers (Claude Code stops at 25,000 tokens, about 80 KB of this text)."""

    def test_big_reports_stay_readable_and_show_the_worst_first(self):
        findings = [{"id": f"F-{i}", "title": "Reflected XSS (/search?q=<payload>)", "vuln_type": "xss", "severity": level, "host": "127.0.0.1",
                     "port": 80, "description": "d" * 400, "raw_output": "r" * 4000, "tool_name": "xss_scanner", "remediation": "Escape it. " * 30}
                    for i, level in enumerate(["Low"] * 150 + ["Critical"] * 5)]
        report = Path(config.REPORTS_DIR) / "scan_20261223_000000_big.json"
        report.parent.mkdir(parents=True, exist_ok=True)
        report.write_text(json.dumps({"target": "http://127.0.0.1", "timestamp": "2026", "all_findings": findings}), encoding="utf-8")
        self.addCleanup(report.unlink)
        answer = handle_get_findings({"report_id": "20261223_000000_big"})
        self.assertLess(len(json.dumps(answer, indent=2)), 80_000)
        self.assertEqual(answer["findings_count"], 155)
        self.assertEqual([f["severity"] for f in answer["findings"][:5]], ["Critical"] * 5)


class VerifyFix(unittest.TestCase):
    def test_every_injection_and_access_flaw_can_be_checked(self):
        for kind in ("sqli", "xss", "command_injection", "ssti", "ssrf", "path_traversal", "csrf", "open_redirect", "idor",
                     "cors", "headers", "auth", "jwt", "dirbrute", "secrets"):
            self.assertIn(kind, VERIFIABLE)

    def test_the_list_in_the_tool_description_is_the_real_one(self):
        tool = next(t for t in TOOLS_MANIFEST if t["name"] == "autosec_verify_fix")
        self.assertEqual(tool["inputSchema"]["properties"]["vulnerability_type"]["enum"], sorted(VERIFIABLE))

    def test_scanners_named_in_the_list_exist(self):
        from core.engine import Engine
        engine = Engine(mock_mode=True)
        engine.load_plugins()
        names = {p.__class__.__name__ for p in engine.plugins}
        for scanners, _ in VERIFIABLE.values():
            self.assertLessEqual(set(scanners), names)

    def test_another_flaw_from_the_same_scanner_does_not_hide_a_fix(self):
        """The SQL scanner also reports weak cookies; those say nothing about the SQL fix."""
        fixed = Flask("fixed")

        @fixed.get("/")
        def home():
            page = make_response('<a href="/search?q=a">Search</a>')
            page.set_cookie("session_id", "abc")
            return page

        @fixed.route("/<path:_>", methods=["GET", "POST"])
        def other(_):
            return "nothing found", 200 if _ == "search" else 404
        with run_fixture_server(fixed) as srv:
            result = handle_verify_fix({"target": srv.base_url, "vulnerability_type": "sqli"})
        self.assertEqual((result["status"], result["remaining_findings_count"]), ("RESOLVED", 0), result)

    def test_a_flaw_on_a_page_only_the_crawler_knows_is_still_seen(self):
        broken = Flask("broken")
        broken.get("/")(lambda: '<a href="/shop/lookup?item=1">Item</a>')

        @broken.get("/shop/lookup")
        def lookup():
            from flask import request
            return ("sqlite3.OperationalError: near", 500) if "'" in request.args.get("item", "") else "ok"
        with run_fixture_server(broken) as srv:
            result = handle_verify_fix({"target": srv.base_url, "vulnerability_type": "sqli"})
        self.assertEqual(result["status"], "STILL_VULNERABLE", result)


class OverStdio(unittest.TestCase):
    def test_a_scan_writes_nothing_but_json_to_stdout(self):
        messages = [{"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
                    {"jsonrpc": "2.0", "method": "notifications/initialized"},
                    {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
                    {"jsonrpc": "2.0", "id": 3, "method": "tools/call",
                     "params": {"name": "autosec_scan", "arguments": {"target": "http://127.0.0.1:8099", "mock": True}}}]
        command, args = server_command()
        run = subprocess.run([command, *args], input="\n".join(map(json.dumps, messages)) + "\n", capture_output=True, text=True,
                             encoding="utf-8", errors="replace", timeout=60, cwd=os.path.expanduser("~"), env=dict(os.environ, AUTOSEC_DATA_DIR=str(config.DATA_DIR)))
        replies = [json.loads(line) for line in run.stdout.splitlines()]
        self.assertEqual([r["id"] for r in replies], [1, 2, 3])
        self.assertEqual(json.loads(replies[2]["result"]["content"][0]["text"])["status"], "success")


class SetupText(unittest.TestCase):
    def setUp(self):
        self.command, self.args = server_command()
        self.setup = setup_for_clients()

    def test_command_uses_this_python_and_full_paths(self):
        self.assertEqual(self.command, sys.executable)
        self.assertEqual(Path(self.args[0]), ROOT / "mcp_server.py")

    def test_cursor_link_carries_the_command(self):
        query = urllib.parse.parse_qs(urllib.parse.urlsplit(self.setup["cursor_link"]).query)
        self.assertTrue(self.setup["cursor_link"].startswith("cursor://anysphere.cursor-deeplink/mcp/install?"))
        self.assertEqual(query["name"], ["autosecaudit"])
        self.assertEqual(json.loads(base64.b64decode(query["config"][0], validate=True)), {"command": self.command, "args": self.args})

    def test_vscode_link_carries_the_command(self):
        scheme, _, payload = self.setup["vscode_link"].partition("?")
        self.assertEqual(scheme, "vscode:mcp/install")
        self.assertEqual(json.loads(urllib.parse.unquote(payload)), {"name": "autosecaudit", "command": self.command, "args": self.args})

    def test_claude_code_command_and_json(self):
        self.assertTrue(self.setup["claude_code"].startswith("claude mcp add --scope user autosecaudit "))
        self.assertIn(f'"{self.args[0]}"', self.setup["claude_code"])
        self.assertEqual(json.loads(self.setup["json"]), {"mcpServers": {"autosecaudit": {"command": self.command, "args": self.args}}})


class ConnectPage(unittest.TestCase):
    def setUp(self):
        auth.init_user_db()
        self.addCleanup(app.config.__setitem__, "WTF_CSRF_ENABLED", app.config.get("WTF_CSRF_ENABLED", True))
        app.config["WTF_CSRF_ENABLED"] = False
        self.client = app.test_client()
        auth.login_test_client(self.client, auth.get_user_by_username("admin")["id"])

    def test_page_offers_each_assistant(self):
        html = self.client.get("/connect").get_data(as_text=True)
        for part in ("cursor://", "vscode:mcp/install?", "claude mcp add", "mcpServers", 'id="testConnection"'):
            self.assertIn(part, html)
        self.assertRegex(html, r'href="/connect"[^>]*aria-current="page"')

    def test_page_is_linked_from_the_scan_page(self):
        self.assertIn('href="/connect"', self.client.get("/scanner").get_data(as_text=True))

    def test_visitors_must_sign_in(self):
        self.assertEqual(app.test_client().get("/connect").status_code, 302)
        self.assertIn(app.test_client().post("/connect/test").status_code, (302, 400, 401))

    def test_paths_are_only_shown_on_this_computer(self):
        html = self.client.get("/connect", environ_base={"REMOTE_ADDR": "192.168.1.20"}).get_data(as_text=True)
        self.assertNotIn("mcp_server.py", html)
        self.assertNotIn("cursor://", html)
        self.assertEqual(self.client.post("/connect/test", environ_base={"REMOTE_ADDR": "192.168.1.20"}).status_code, 403)

    def test_connection_test_talks_to_the_real_server(self):
        self.assertEqual(self.client.get("/connect/test").status_code, 405)
        reply = self.client.post("/connect/test")
        self.assertEqual(reply.status_code, 200, reply.get_data(as_text=True))
        self.assertEqual(reply.get_json(), {"ok": True, "tools": len(TOOLS_MANIFEST)})


if __name__ == "__main__":
    unittest.main()
