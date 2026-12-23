"""One-click launchers: the .bat files in launch/ and tools/launcher.py behind them."""

import http.server
import os
import re
import socket
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import launcher  # noqa: E402

LAUNCH_DIR = ROOT / "launch"


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class _Page(http.server.BaseHTTPRequestHandler):
    body = b"<title>something else</title>"

    def do_GET(self):  # noqa: N802
        self.send_response(200)
        self.end_headers()
        self.wfile.write(self.body)

    def log_message(self, *args):
        pass


class _Site:
    def __init__(self, body: bytes):
        handler = type("Page", (_Page,), {"body": body})
        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
        self.port = self.server.server_address[1]

    def __enter__(self):
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        return self

    def __exit__(self, *exc):
        self.server.shutdown()
        self.server.server_close()


class LauncherFiles(unittest.TestCase):
    def _bats(self):
        return sorted(LAUNCH_DIR.glob("*.bat"))

    def test_there_is_one_click_file_for_every_service(self):
        text = "\n".join(p.read_text(encoding="utf-8") for p in self._bats())
        for key in list(launcher.SERVICES) + ["setup", "all", "stop"]:
            self.assertRegex(text, rf"(?m)[\" ]{re.escape(key)}\s*$|[\" ]{re.escape(key)}[\" ]", f"no .bat starts {key!r}")

    def test_bat_files_are_portable(self):
        for bat in LAUNCH_DIR.rglob("*.bat"):
            raw = bat.read_bytes()
            self.assertNotIn(b"\n", raw.replace(b"\r\n", b""), f"{bat.name} needs CRLF line endings for cmd.exe")
            text = raw.decode("utf-8")
            self.assertNotRegex(text, r"(?i)\b[a-z]:\\", f"{bat.name} contains an absolute path")
            self.assertNotRegex(text, r"(?i)password\s*=", f"{bat.name} contains a password")

    def test_ports_are_unique_and_juice_shop_matches_compose(self):
        ports = [s.port for s in launcher.SERVICES.values()]
        self.assertEqual(len(ports), len(set(ports)))
        compose = (ROOT / "docker-compose.yml").read_text(encoding="utf-8")
        self.assertIn(f"127.0.0.1:{launcher.SERVICES['juice-shop'].port}:3000", compose)

    def test_launcher_starts_with_only_the_standard_library(self):
        """setup runs it before anything is installed."""
        out = subprocess.run([sys.executable, "-I", "-S", str(ROOT / "tools" / "launcher.py"), "--help"],
                             capture_output=True, text=True, cwd=ROOT)
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertIn("juice-shop", out.stdout)


class Ports(unittest.TestCase):
    def test_port_in_use(self):
        port = _free_port()
        self.assertFalse(launcher.port_in_use(port))
        with _Site(b"x") as site:
            self.assertTrue(launcher.port_in_use(site.port))

    def test_wait_until_up_gives_up_when_the_process_dies(self):
        dead = subprocess.Popen([sys.executable, "-c", "pass"])
        dead.wait()
        self.assertFalse(launcher.wait_until_up(f"http://127.0.0.1:{_free_port()}/", timeout=30, process=dead))


class StartingAService(unittest.TestCase):
    def _run_with(self, body: bytes):
        with _Site(body) as site, patch.object(launcher, "open_browser") as browser, \
                patch.object(launcher.subprocess, "Popen") as popen:
            service = launcher.SERVICES["website"].with_port(site.port)
            code = launcher.run_service(service)
        return code, browser, popen

    def test_already_running_just_opens_the_browser(self):
        code, browser, popen = self._run_with(b"<title>Sign in - AutoSecAudit</title>")
        self.assertEqual(code, 0)
        browser.assert_called_once()
        popen.assert_not_called()

    def test_every_service_can_be_recognised_when_it_is_already_running(self):
        for service in launcher.SERVICES.values():
            self.assertTrue(service.marker, f"{service.key} has no marker")
        self.assertIn(launcher.SERVICES["testbed-1"].marker, (ROOT / "testbed" / "app.py").read_text(encoding="utf-8"))
        self.assertIn(launcher.SERVICES["testbed-2"].marker, (ROOT / "testbed" / "app2.py").read_text(encoding="utf-8"))

    def test_port_taken_by_another_program_is_explained(self):
        with patch("builtins.print") as out:
            code, browser, popen = self._run_with(b"<title>something else</title>")
        self.assertEqual(code, 1)
        browser.assert_not_called()
        popen.assert_not_called()
        self.assertIn("another program", " ".join(str(c.args[0]) for c in out.call_args_list if c.args))

    def test_website_never_asks_for_the_mode_in_the_terminal(self):
        self.assertIn("--real", launcher.SERVICES["website"].command)


class FirstRunPassword(unittest.TestCase):
    def test_generated_only_when_there_is_no_user_database(self):
        with tempfile.TemporaryDirectory() as tmp:
            env = {"AUTOSEC_DATA_DIR": tmp}
            first = launcher.first_run_password(env)
            self.assertGreaterEqual(len(first), 12)
            self.assertNotEqual(first, launcher.first_run_password(env))
            (Path(tmp) / "users.db").write_bytes(b"")
            self.assertIsNone(launcher.first_run_password(env))

    def test_an_explicit_password_wins(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.assertIsNone(launcher.first_run_password({"AUTOSEC_DATA_DIR": tmp, "AUTOSEC_ADMIN_PASSWORD": "x"}))


class Stopping(unittest.TestCase):
    def test_a_reused_pid_is_never_killed(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(launcher, "RUN_DIR", Path(tmp)), \
                patch.object(launcher, "command_line", return_value="notepad.exe"), \
                patch.object(launcher, "kill_tree") as kill, patch.object(launcher, "stop_juice_shop"):
            (Path(tmp) / "website.pid").write_text("4242", encoding="utf-8")
            launcher.stop_all()
            kill.assert_not_called()
            self.assertFalse((Path(tmp) / "website.pid").exists())

    def test_our_own_process_is_stopped(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(launcher, "RUN_DIR", Path(tmp)), \
                patch.object(launcher, "command_line", return_value=f'python.exe "{ROOT / "main.py"}" server --real'), \
                patch.object(launcher, "kill_tree") as kill, patch.object(launcher, "stop_juice_shop"):
            (Path(tmp) / "website.pid").write_text("4242", encoding="utf-8")
            launcher.stop_all()
            kill.assert_called_once_with(4242)


class JuiceShop(unittest.TestCase):
    def test_missing_docker_is_explained(self):
        with patch.object(launcher.shutil, "which", return_value=None), patch("builtins.print") as out, \
                patch.object(launcher, "port_in_use", return_value=False):
            self.assertEqual(launcher.start_juice_shop(), 1)
        self.assertIn("Docker Desktop", " ".join(str(c.args[0]) for c in out.call_args_list if c.args))

    def _docker(self, existing):
        calls = []

        def run(cmd, **kwargs):
            calls.append(" ".join(cmd))
            return subprocess.CompletedProcess(cmd, 0, stdout="abc123\n" if existing and "ps" in cmd else "")

        with patch.object(launcher.shutil, "which", return_value="docker"), \
                patch.object(launcher, "port_in_use", return_value=False), \
                patch.object(launcher, "_docker_ready", return_value=True), \
                patch.object(launcher, "wait_until_up", return_value=True), \
                patch.object(launcher, "open_browser"), patch.object(launcher.subprocess, "run", side_effect=run):
            self.assertEqual(launcher.start_juice_shop(), 0)
            launcher.stop_juice_shop()
        return calls

    def test_first_start_uses_the_pinned_image_on_this_computer_only(self):
        created = next(c for c in self._docker(existing=False) if c.startswith("docker run"))
        self.assertIn("-p 127.0.0.1:3000:3000", created)
        self.assertRegex(created, r"bkimminich/juice-shop:v\d")

    def test_later_starts_reuse_our_container_and_nothing_is_removed(self):
        calls = self._docker(existing=True)
        self.assertIn(f"docker start {launcher.JUICE_SHOP_CONTAINER}", calls)
        self.assertFalse([c for c in calls if c.startswith(("docker run", "docker rm"))])

    def test_a_container_named_juice_shop_by_the_user_is_never_touched(self):
        for existing in (True, False):
            for call in self._docker(existing):
                self.assertNotRegex(call, r"docker (start|stop|rm) juice-shop$")


if __name__ == "__main__":
    unittest.main()
