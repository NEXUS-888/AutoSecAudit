#!/usr/bin/env python3
"""Starts and stops everything in the project. The .bat files in launch/ are thin wrappers around this.

    python tools/launcher.py setup          create .venv and install requirements.txt
    python tools/launcher.py website        dashboard            http://localhost:5000
    python tools/launcher.py testbed-1      vulnerable app 1     http://127.0.0.1:8080
    python tools/launcher.py testbed-2      vulnerable app 2     http://127.0.0.1:8081
    python tools/launcher.py demo-shop      SQL injection shop   http://127.0.0.1:8082  (../demo_site)
    python tools/launcher.py juice-shop     OWASP Juice Shop     http://localhost:3000  (Docker)
    python tools/launcher.py all            both testbeds and the website
    python tools/launcher.py stop           stop whatever the launchers started

Only the standard library is imported here, because `setup` runs before anything is installed.
"""

import argparse
import dataclasses
import importlib.util
import os
import re
import secrets
import shutil
import socket
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
import webbrowser
from pathlib import Path
from typing import Mapping, Optional, Tuple

ROOT = Path(__file__).resolve().parents[1]
VENV = ROOT / ".venv"
VENV_PYTHON = VENV / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
RUN_DIR = ROOT / "data" / "run"
DEMO_SHOP = ROOT.parent / "demo_site" / "app.py"
MIN_PYTHON = (3, 10)
DOCKER_START_SECONDS = 180
JUICE_SHOP_START_SECONDS = 120
JUICE_SHOP_CONTAINER = "autosecaudit-juice-shop"


@dataclasses.dataclass(frozen=True)
class Service:
    key: str
    title: str
    port: int
    command: Tuple[str, ...]
    marker: str           # text its front page contains, used to recognise it when the port is already taken
    path: str = "/"
    host: str = "127.0.0.1"
    note: str = ""

    @property
    def url(self) -> str:
        return f"http://{self.host}:{self.port}{self.path}"

    def with_port(self, port: int) -> "Service":
        return dataclasses.replace(self, port=port)


_MAIN = str(ROOT / "main.py")
SERVICES = {s.key: s for s in (
    Service("website", "AutoSecAudit website", 5000, (_MAIN, "server", "--real"), "AutoSecAudit", "/login",
            host="localhost"),
    Service("testbed-1", "Testbed 1", 8080, (_MAIN, "testbed", "--port", "8080"),
            "AutoSecAudit Target Sandbox",
            note="Intentionally vulnerable. Scan it from the website with the Full profile."),
    Service("testbed-2", "Testbed 2", 8081, (_MAIN, "testbed", "--app2", "--port", "8081"), "App2",
            note="Has a login form. For a signed-in scan use admin / admin with login path /login."),
    Service("demo-shop", "Demo shop", 8082, (str(ROOT / "tools" / "launcher.py"), "serve-demo-shop"), "Campus Shop",
            note="The SQL injection shop from ../demo_site, used in the MCP demo."),
    Service("juice-shop", "OWASP Juice Shop", 3000, (), "Juice Shop", host="localhost"),
)}


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------
def port_in_use(port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(0.5)
        return s.connect_ex(("127.0.0.1", port)) == 0


def fetch(url: str, timeout: float = 3.0) -> Optional[str]:
    """The page body, or None when nothing answers. An HTTP error status still counts as an answer."""
    try:
        with urllib.request.urlopen(url, timeout=timeout) as response:
            return response.read(200_000).decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.read(200_000).decode("utf-8", "replace")
    except (OSError, ValueError):
        return None


def wait_until_up(url: str, timeout: float, process: Optional[subprocess.Popen] = None) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if process is not None and process.poll() is not None:
            return False
        if fetch(url, timeout=2.0) is not None:
            return True
        time.sleep(0.4)
    return False


def open_browser(url: str) -> None:
    if os.environ.get("AUTOSEC_NO_BROWSER") != "1":
        webbrowser.open(url)


def banner(*lines: str) -> None:
    print("\n" + "-" * 64)
    for line in lines:
        print("  " + line)
    print("-" * 64 + "\n", flush=True)


def first_run_password(env: Mapping[str, str]) -> Optional[str]:
    """A new admin password when the dashboard has no accounts yet, otherwise None.

    The dashboard would generate one itself, but only on the first request and in the middle of its log.
    """
    data_dir = Path(env.get("AUTOSEC_DATA_DIR") or ROOT / "data")
    if env.get("AUTOSEC_ADMIN_PASSWORD") or (data_dir / "users.db").exists():
        return None
    return secrets.token_urlsafe(12)


# ---------------------------------------------------------------------------
# Setup
# ---------------------------------------------------------------------------
def _has_requirements(python: Path) -> bool:
    check = "import flask, flask_wtf, jinja2, requests, yaml, reportlab, urllib3"
    return subprocess.run([str(python), "-c", check], capture_output=True).returncode == 0


def setup() -> int:
    if sys.version_info < MIN_PYTHON:
        print(f"Python {MIN_PYTHON[0]}.{MIN_PYTHON[1]} or newer is needed; this is {sys.version.split()[0]}.")
        return 1
    if not VENV_PYTHON.exists():
        print("Creating the virtual environment in .venv ...", flush=True)
        if subprocess.run([sys.executable, "-m", "venv", str(VENV)]).returncode != 0:
            print("Could not create .venv.")
            return 1
    if _has_requirements(VENV_PYTHON):
        print("Python packages are already installed.")
    else:
        print("Installing packages from requirements.txt ...", flush=True)
        done = subprocess.run([str(VENV_PYTHON), "-m", "pip", "install", "--disable-pip-version-check",
                               "-r", str(ROOT / "requirements.txt")])
        if done.returncode != 0:
            print("\nThe packages could not be installed. Check the internet connection and run setup again.")
            return 1
    banner("Setup is complete.", "Start the site with launch\\2_website.bat")
    return 0


# ---------------------------------------------------------------------------
# Starting services
# ---------------------------------------------------------------------------
def run_service(service: Service) -> int:
    """Run a service in this window until it is closed. Opens the browser once it answers."""
    if port_in_use(service.port):
        page = fetch(service.url)
        if page is not None and service.marker and service.marker in page:
            print(f"{service.title} is already running at {service.url}")
            open_browser(service.url)
            return 0
        print(f"Port {service.port} is already used by another program or an earlier window, so {service.title} "
              "cannot start.\nClose that program, or run launch\\stop_everything.bat, and try again.")
        return 1

    env = dict(os.environ, PYTHONUNBUFFERED="1")
    lines = [f"{service.title}   {service.url}"]
    if service.note:
        lines.append(service.note)
    if service.key == "website":
        password = first_run_password(env)
        if password:
            env["AUTOSEC_ADMIN_PASSWORD"] = password
            lines += ["", "First run. Sign in with:", "  user      admin", f"  password  {password}",
                      "Write it down: it is not shown again."]
        else:
            lines.append("Sign in with your existing account.")
    lines += ["", "Close this window or press Ctrl+C to stop."]
    banner(*lines)

    process = subprocess.Popen([sys.executable, *service.command], cwd=str(ROOT), env=env)
    RUN_DIR.mkdir(parents=True, exist_ok=True)
    pid_file = RUN_DIR / f"{service.key}.pid"
    pid_file.write_text(str(process.pid), encoding="utf-8")

    def open_when_ready() -> None:
        if wait_until_up(service.url, timeout=60, process=process):
            open_browser(service.url)

    threading.Thread(target=open_when_ready, daemon=True).start()
    try:
        return process.wait()
    except KeyboardInterrupt:
        process.terminate()
        process.wait(timeout=10)
        return 0
    finally:
        pid_file.unlink(missing_ok=True)


def start_all() -> int:
    """Each testbed in its own window, then the website in this one."""
    for key in ("testbed-1", "testbed-2"):
        service = SERVICES[key]
        if port_in_use(service.port):
            print(f"{service.title}: port {service.port} is already in use, leaving it alone.")
            continue
        flags = subprocess.CREATE_NEW_CONSOLE if os.name == "nt" else 0
        subprocess.Popen([sys.executable, str(ROOT / "tools" / "launcher.py"), key], cwd=str(ROOT),
                         env=dict(os.environ, AUTOSEC_NO_BROWSER="1"), creationflags=flags)
        print(f"{service.title}: {service.url}")
    return run_service(SERVICES["website"])


def serve_demo_shop() -> int:
    if not DEMO_SHOP.exists():
        print(f"The demo shop was not found at {DEMO_SHOP}.")
        return 1
    spec = importlib.util.spec_from_file_location("demo_shop", DEMO_SHOP)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    module.app.run(host="127.0.0.1", port=SERVICES["demo-shop"].port, debug=False)
    return 0


# ---------------------------------------------------------------------------
# OWASP Juice Shop (Docker)
# ---------------------------------------------------------------------------
def juice_shop_image() -> str:
    """The version pinned in docker-compose.yml, so it is written down in one place."""
    compose = (ROOT / "docker-compose.yml").read_text(encoding="utf-8")
    return re.search(r"image:\s*(bkimminich/juice-shop:\S+)", compose).group(1)


def _docker_ready() -> bool:
    try:
        return subprocess.run(["docker", "info"], capture_output=True, timeout=20).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def _start_docker_desktop() -> bool:
    candidates = [Path(os.environ[v]) / "Docker" / "Docker" / "Docker Desktop.exe"
                  for v in ("ProgramFiles", "LOCALAPPDATA") if os.environ.get(v)]
    app = next((c for c in candidates if c.exists()), None)
    if app is None:
        return False
    print("Starting Docker Desktop. The first start can take a couple of minutes ...", flush=True)
    subprocess.Popen([str(app)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    deadline = time.time() + DOCKER_START_SECONDS
    while time.time() < deadline:
        if _docker_ready():
            return True
        time.sleep(3)
    return False


def start_juice_shop() -> int:
    service = SERVICES["juice-shop"]
    if port_in_use(service.port):
        return run_service(service)  # already ours, or taken by something else: same messages as everywhere
    if shutil.which("docker") is None:
        print("Juice Shop runs in Docker, and Docker Desktop is not installed.\n"
              "Install it from https://www.docker.com/products/docker-desktop/ and run this again.")
        return 1
    if not _docker_ready() and not _start_docker_desktop():
        print("Docker Desktop is installed but did not start. Open it once by hand, wait until it says it is "
              "running, and run this again.")
        return 1
    # A container of our own: one the user made may publish this deliberately vulnerable app to the whole network.
    existing = subprocess.run(["docker", "ps", "-aq", "--filter", f"name=^/{JUICE_SHOP_CONTAINER}$"],
                              capture_output=True, text=True)
    if existing.stdout.strip():
        up = subprocess.run(["docker", "start", JUICE_SHOP_CONTAINER], stdout=subprocess.DEVNULL)
    else:
        print("Creating the Juice Shop container. The first run downloads the image ...", flush=True)
        up = subprocess.run(["docker", "run", "-d", "--name", JUICE_SHOP_CONTAINER,
                             "-p", f"127.0.0.1:{service.port}:3000", juice_shop_image()], stdout=subprocess.DEVNULL)
    if up.returncode != 0:
        print("\nDocker could not start Juice Shop. The message above says why.")
        return 1
    if not wait_until_up(service.url, timeout=JUICE_SHOP_START_SECONDS):
        print(f"The container started but {service.url} did not answer. Look at: docker logs {JUICE_SHOP_CONTAINER}")
        return 1
    banner(f"{service.title}   {service.url}", "It keeps running in the background.",
           "Stop it with launch\\stop_everything.bat")
    open_browser(service.url)
    return 0


def stop_juice_shop() -> None:
    """Stop our own container. It is kept, so the next start is quick."""
    if shutil.which("docker") is None or not _docker_ready():
        return
    running = subprocess.run(["docker", "ps", "-q", "--filter", f"name=^/{JUICE_SHOP_CONTAINER}$"],
                             capture_output=True, text=True)
    if running.stdout.strip():
        subprocess.run(["docker", "stop", JUICE_SHOP_CONTAINER], capture_output=True)
        print("Stopped OWASP Juice Shop.")


# ---------------------------------------------------------------------------
# Stopping
# ---------------------------------------------------------------------------
def command_line(pid: int) -> str:
    """The command line of a running process, or '' when there is none."""
    if os.name == "nt":
        query = f"(Get-CimInstance Win32_Process -Filter 'ProcessId={pid}').CommandLine"
        out = subprocess.run(["powershell", "-NoProfile", "-Command", query], capture_output=True, text=True)
        return out.stdout.strip()
    try:
        return Path(f"/proc/{pid}/cmdline").read_bytes().replace(b"\0", b" ").decode("utf-8", "replace")
    except OSError:
        return ""


def kill_tree(pid: int) -> None:
    if os.name == "nt":
        subprocess.run(["taskkill", "/PID", str(pid), "/T", "/F"], capture_output=True)
    else:
        os.kill(pid, 15)


def stop_all() -> int:
    """Stop only what the launchers started: each pid is checked against this project before it is killed."""
    stopped = 0
    for pid_file in sorted(RUN_DIR.glob("*.pid")) if RUN_DIR.exists() else []:
        try:
            pid = int(pid_file.read_text(encoding="utf-8").strip())
        except ValueError:
            pid = 0
        if pid and str(ROOT).lower() in command_line(pid).lower():
            kill_tree(pid)
            stopped += 1
            service = SERVICES.get(pid_file.stem)
            print(f"Stopped {service.title if service else pid_file.stem}.")
        pid_file.unlink(missing_ok=True)
    stop_juice_shop()
    if not stopped:
        print("No website or testbed window was running.")
    return 0


# ---------------------------------------------------------------------------
def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("target", choices=["setup", *SERVICES, "all", "stop", "serve-demo-shop"])
    target = parser.parse_args(argv).target
    if target == "setup":
        return setup()
    if target == "stop":
        return stop_all()
    if target == "juice-shop":
        return start_juice_shop()
    if target == "serve-demo-shop":
        return serve_demo_shop()
    if target == "demo-shop" and not DEMO_SHOP.exists():
        return serve_demo_shop()
    if target == "all":
        return start_all()
    return run_service(SERVICES[target])


if __name__ == "__main__":
    sys.exit(main())
