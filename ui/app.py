import os
import re
import functools
import ipaddress
import logging
import socket
import threading
import uuid
import queue
import time
import urllib.parse
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from typing import Optional
from markupsafe import Markup
from flask import Flask, render_template, request, redirect, url_for, send_file, abort, Response, jsonify, session, has_request_context
from flask.sessions import SecureCookieSessionInterface
from functools import wraps
from pathlib import Path
from werkzeug.utils import secure_filename
from flask_wtf.csrf import CSRFProtect, CSRFError
import json
import tempfile

import config
import core.auth as auth
from core.engine import Engine
from core.mcp_setup import count_server_tools, setup_for_clients
from core.models import Report
from core.utils import load_json, is_target_allowed, check_target_reachable
from core.pipeline import run_scan_pipeline, ScanRequest, ScanCancelledError
from reports.generator import ReportGenerator, _enrich_report_data, page_assets
from intelligence.enricher import Enricher
from intelligence.compliance import ComplianceMapper

logger = logging.getLogger(__name__)

app = Flask(__name__, static_folder=str(Path(__file__).parent / "static"), static_url_path="/static")
app.secret_key = config.SECRET_KEY
app.config["TEMPLATES_AUTO_RELOAD"] = True
app.config["SEND_FILE_MAX_AGE_DEFAULT"] = 0
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = config.SESSION_COOKIE_SAMESITE
app.config["SESSION_COOKIE_SECURE"] = config.SESSION_COOKIE_SECURE
app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(hours=12)
app.config.setdefault("WTF_CSRF_ENABLED", True)


class AutoSecSessionInterface(SecureCookieSessionInterface):
    """Session interface that defaults Secure=True on HTTPS requests and honors AUTOSEC_COOKIE_SECURE."""

    def get_cookie_secure(self, app):
        if has_request_context():
            is_https = bool(
                request.is_secure
                or request.headers.get("X-Forwarded-Proto", "").strip().lower() == "https"
            )
            return config.resolve_cookie_secure(is_https=is_https)
        return config.resolve_cookie_secure(is_https=bool(super().get_cookie_secure(app)))


app.session_interface = AutoSecSessionInterface()


class AutoSecCSRFProtect(CSRFProtect):
    """CSRF protection supporting standard form fields, headers, and JSON body."""

    def _get_csrf_token(self):
        token = super()._get_csrf_token()
        if token:
            return token
        if request.is_json:
            try:
                data = request.get_json(silent=True)
                if isinstance(data, dict):
                    field_name = app.config.get("WTF_CSRF_FIELD_NAME", "csrf_token")
                    return data.get(field_name)
            except Exception:
                pass
        return None


csrf = AutoSecCSRFProtect(app)


@app.errorhandler(CSRFError)
def handle_csrf_error(e):
    if request.is_json or request.path.startswith("/api/") or request.path.startswith("/scan/") or request.path.startswith("/report/"):
        return jsonify({"success": False, "error": e.description, "message": "CSRF validation failed."}), 400
    return render_template("auth.html", mode="login", error=f"CSRF Error: {e.description}"), 400


# ---------------------------------------------------------------------------
# In-memory Login Throttling (AUD-15)
# ---------------------------------------------------------------------------
LOGIN_FAILURES = {}  # {ip: [timestamp, ...]}
LOGIN_FAILURES_LOCK = threading.Lock()
LOGIN_WINDOW_SECONDS = 300  # 5 minutes
MAX_LOGIN_FAILURES = 5


def reset_login_throttles():
    """Clear in-memory login failure counts (useful for testing)."""
    with LOGIN_FAILURES_LOCK:
        LOGIN_FAILURES.clear()


def _get_client_ip() -> str:
    return request.remote_addr or "127.0.0.1"


def _reserve_login_attempt(ip: str) -> bool:
    """
    Atomically check whether the IP is under the failure threshold.
    If under the threshold, reserve an attempt timestamp immediately
    under the lock to eliminate check-then-act concurrency races.
    Returns True if attempt is allowed, False if throttled (>= 5 failures).
    """
    now = time.time()
    with LOGIN_FAILURES_LOCK:
        if len(LOGIN_FAILURES) > 1000:
            stale_ips = [
                k for k, ts in list(LOGIN_FAILURES.items())
                if not ts or now - ts[-1] >= LOGIN_WINDOW_SECONDS
            ]
            for k in stale_ips:
                del LOGIN_FAILURES[k]

        timestamps = LOGIN_FAILURES.get(ip, [])
        recent = [t for t in timestamps if now - t < LOGIN_WINDOW_SECONDS]
        if len(recent) >= MAX_LOGIN_FAILURES:
            LOGIN_FAILURES[ip] = recent
            return False

        recent.append(now)
        LOGIN_FAILURES[ip] = recent
        return True


def _release_login_reservation(ip: str):
    """If a login succeeds, clear failures for that IP."""
    with LOGIN_FAILURES_LOCK:
        LOGIN_FAILURES.pop(ip, None)


def _is_login_throttled(ip: str) -> bool:
    now = time.time()
    with LOGIN_FAILURES_LOCK:
        timestamps = LOGIN_FAILURES.get(ip, [])
        recent = [t for t in timestamps if now - t < LOGIN_WINDOW_SECONDS]
        LOGIN_FAILURES[ip] = recent
        return len(recent) >= MAX_LOGIN_FAILURES


def _record_login_failure(ip: str):
    now = time.time()
    with LOGIN_FAILURES_LOCK:
        timestamps = LOGIN_FAILURES.get(ip, [])
        recent = [t for t in timestamps if now - t < LOGIN_WINDOW_SECONDS]
        recent.append(now)
        LOGIN_FAILURES[ip] = recent


def _clear_login_failures(ip: str):
    with LOGIN_FAILURES_LOCK:
        LOGIN_FAILURES.pop(ip, None)


def _safe_next_url(target: Optional[str]) -> str:
    """Validate that `next` URL is a safe local relative path; fallback to /dashboard."""
    fallback = url_for("dashboard")
    if not target or not isinstance(target, str):
        return fallback
    target = target.strip()
    if not target.startswith("/") or target.startswith("//") or target.startswith("/\\"):
        return fallback
    if "\\" in target:
        return fallback
    try:
        parsed = urllib.parse.urlsplit(target)
        if parsed.scheme or parsed.netloc:
            return fallback
    except Exception:
        return fallback
    return target

# ---------------------------------------------------------------------------
# SSE Scan Progress: in-memory job store & bounded executor
# ---------------------------------------------------------------------------
import concurrent.futures

scan_jobs = {}  # {scan_id: {"status", "target", "profile", "events", "condition", "progress_queue", "report_name", "error", "created_at"}}
scan_jobs_lock = threading.Lock()
_scan_start_lock = threading.Lock()

SCAN_JOB_TTL_SECONDS = int(os.environ.get("AUTOSEC_SCAN_JOB_TTL", "3600"))


def _get_max_concurrent_scans() -> int:
    val = app.config.get("AUTOSEC_MAX_CONCURRENT_SCANS")
    if val is not None:
        try:
            return int(val)
        except (ValueError, TypeError):
            pass
    env_val = os.environ.get("AUTOSEC_MAX_CONCURRENT_SCANS")
    if env_val is not None:
        try:
            return int(env_val)
        except (ValueError, TypeError):
            pass
    return 2


class BoundedScanExecutor:
    """Bounded executor enforcing AUTOSEC_MAX_CONCURRENT_SCANS limit."""

    @property
    def max_workers(self) -> int:
        return _get_max_concurrent_scans()

    def _is_job_active(self, job: dict) -> bool:
        if job.get("status") in ("starting", "running"):
            t = job.get("thread")
            if t is None or getattr(t, "ident", None) is None or t.is_alive():
                return True
        return False

    def active_count(self) -> int:
        with scan_jobs_lock:
            return sum(1 for j in scan_jobs.values() if self._is_job_active(j))

    def can_accept(self) -> bool:
        return self.active_count() < self.max_workers

    def try_reserve(self, scan_id: str, job_dict: dict) -> tuple:
        """Atomically check capacity and register job if capacity is available.
        Returns (accepted, active_count, max_workers).
        """
        with scan_jobs_lock:
            count = sum(1 for j in scan_jobs.values() if self._is_job_active(j))
            limit = self.max_workers
            if count >= limit:
                return False, count, limit
            scan_jobs[scan_id] = job_dict
            return True, count + 1, limit

    def submit(self, job_dict: dict, fn, *args, **kwargs) -> threading.Thread:
        t = threading.Thread(target=fn, args=args, kwargs=kwargs, daemon=True)
        t.start()
        job_dict["thread"] = t
        return t


_scan_executor = BoundedScanExecutor()


def _emit_job_event(job: dict, stage: str, message: str, progress: int = 0, detail: str = "", status: str = None):
    """Append event to the job's append-only event list and notify all waiting SSE subscribers."""
    rep_name = detail if stage == "done" else (job.get("report_name") if job else None)
    cond = job.get("condition")
    if cond is None:
        if status and job is not None:
            if not (job.get("status") in ("cancelled", "error") and status not in ("cancelled", "error")):
                job["status"] = status
        return
    with cond:
        if status:
            if not (job.get("status") in ("cancelled", "error") and status not in ("cancelled", "error")):
                job["status"] = status
        events = job.setdefault("events", [])
        event_id = len(events) + 1
        event = {
            "id": event_id,
            "stage": stage,
            "message": message,
            "progress": progress,
            "percent": progress,
            "detail": detail,
            "report_name": rep_name,
        }
        events.append(event)
        cond.notify_all()


def _cleanup_stale_jobs():
    """Remove any jobs older than TTL; jobs running longer than 2 x SCAN_TIMEOUT are marked error."""
    now = time.time()
    scan_timeout = getattr(config, "SCAN_TIMEOUT", 300)
    max_run_time = 2 * scan_timeout
    ttl = app.config.get("AUTOSEC_SCAN_JOB_TTL", SCAN_JOB_TTL_SECONDS)

    with scan_jobs_lock:
        to_delete = []
        for sid, job in list(scan_jobs.items()):
            created = job.get("created_at", 0)
            status = job.get("status")

            # 1. Stuck jobs running longer than 2 x SCAN_TIMEOUT are marked error
            if status in ("starting", "running") and (now - created) > max_run_time:
                job["error"] = f"Scan timed out after {int(now - created)}s (exceeded 2x SCAN_TIMEOUT)"
                _emit_job_event(
                    job,
                    "error",
                    f"Scan timed out (exceeded {max_run_time}s)",
                    progress=0,
                    status="error"
                )

            # 2. TTL cleanup: remove any job older than TTL
            if (now - created) > ttl:
                to_delete.append(sid)

        for sid in to_delete:
            del scan_jobs[sid]
    if to_delete:
        logger.info(f"Cleaned up {len(to_delete)} stale scan job(s)")


# ---------------------------------------------------------------------------
# Security: Validate report IDs to prevent path traversal
# ---------------------------------------------------------------------------
REPORT_ID_PATTERN = re.compile(r"^(?!.*\.\.)[\w\.-]+$")


def _validate_report_id(report_id: str) -> str:
    """Validate report_id contains only safe characters (alphanumeric, dash, underscore)."""
    if not REPORT_ID_PATTERN.match(report_id):
        abort(400, description="Invalid report ID.")
    return report_id


# ---------------------------------------------------------------------------
# Security: Add security headers to all responses
# ---------------------------------------------------------------------------
@functools.lru_cache(maxsize=None)
def _static_text(name: str) -> Markup:
    return Markup((Path(app.static_folder) / name).read_text(encoding="utf-8"))


@app.context_processor
def inline_static_helper():
    """Templates place their CSS and JS in the page itself, so a page works after a single request.

    With Docker Desktop running, Chrome loses some connections to 127.0.0.1; a page without its script is dead.
    """
    if app.debug:
        _static_text.cache_clear()
    return {"inline_static": _static_text}


@app.after_request
def add_security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    response.headers["X-XSS-Protection"] = "1; mode=block"
    if response.mimetype != "text/event-stream":
        response.headers["Connection"] = "close"
    return response


# ---------------------------------------------------------------------------
# Authentication Helper & Flask Routes
# ---------------------------------------------------------------------------

def get_current_user():
    """Retrieve logged-in user from session, if any."""
    user_id = session.get("user_id")
    sid = session.get("sid")
    if user_id:
        if not sid or auth.is_session_revoked(sid):
            session.clear()
            return None
        return auth.get_user_by_id(user_id)
    return None


def _can_access_report(user: Optional[dict], report_data: Optional[dict]) -> bool:
    """Return True if user is admin or owns the report. Legacy owner-less reports are admin-only."""
    if not user or not isinstance(report_data, dict):
        return False
    if user.get("role") == "admin":
        return True
    owner = report_data.get("owner")
    if not owner:
        return False
    return str(owner) == str(user.get("id"))


def _can_access_job(user: Optional[dict], job: Optional[dict]) -> bool:
    """Return True if user is admin or owns the scan job. Legacy owner-less jobs are admin-only."""
    if not user or not isinstance(job, dict):
        return False
    if user.get("role") == "admin":
        return True
    owner = job.get("owner")
    if not owner:
        return False
    return str(owner) == str(user.get("id"))


def login_required(f):
    """Enforce user authentication. HTML routes redirect to /login?next=...; JSON/SSE routes return 401."""
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if not get_current_user():
            is_json_or_sse = (
                request.is_json
                or request.path.startswith("/api/")
                or request.path.startswith("/scan/")
                or request.headers.get("Accept") == "text/event-stream"
                or "application/json" in request.headers.get("Accept", "")
                or request.headers.get("X-Requested-With") == "XMLHttpRequest"
            )
            if is_json_or_sse:
                return jsonify({"error": "Authentication required", "status": "unauthorized"}), 401

            next_url = request.full_path if request.query_string else request.path
            return redirect(url_for("login", next=next_url))
        return f(*args, **kwargs)
    return decorated_function


@app.route("/")
@app.route("/landing")
def index():
    """Public landing page."""
    return render_template("landing.html", user=get_current_user(), scanner_count=_scanner_count())


def _scan_rows(user: Optional[dict], limit: Optional[int] = None) -> list:
    """The scans this user may see, newest first, with the numbers the scan list and history show."""
    rows = []
    reports_dir = Path(config.REPORTS_DIR)
    if not reports_dir.exists():
        return rows
    for path in sorted(reports_dir.glob("scan_*.json"), reverse=True):
        try:
            data = load_json(str(path))
            if not data or not _can_access_report(user, data):
                continue
            summary = data.get("summary") or {}
            timestamp = str(data.get("timestamp") or "")
            rows.append({
                "report_id": path.stem.replace("scan_", ""),
                "timestamp": timestamp,
                "date_short": timestamp[5:10],
                "target": data.get("target") or "unknown",
                **{key: summary.get(key, 0) for key in ("total", "critical", "high", "medium", "low", "info")},
            })
        except Exception as e:
            logger.debug(f"Skipping corrupt report {path}: {e}")
        if limit and len(rows) >= limit:
            break
    return rows


# Test apps started by the files in launch/ (same ports as tools/launcher.py)
LOCAL_TARGETS = (
    {"name": "Testbed 1", "port": 8080, "url": "http://127.0.0.1:8080"},
    {"name": "Testbed 2", "port": 8081, "url": "http://127.0.0.1:8081"},
    {"name": "Demo shop", "port": 8082, "url": "http://127.0.0.1:8082"},
    {"name": "Juice Shop", "port": 3000, "url": "http://localhost:3000"},
)

PROFILE_TEXT = {
    "full": ("Everything", "Every scanner. The most complete result."),
    "owasp": ("OWASP Top 10", "Injection, sign-in, access control and misconfiguration."),
    "api": ("API", "Access to other users' data, tokens, CORS and rate limits."),
    "recon": ("Exposure", "Open ports, TLS, exposed files and headers. No injection tests."),
}


@functools.lru_cache(maxsize=1)
def _scanner_count() -> int:
    from core.engine import Engine
    return Engine(mock_mode=True).load_plugins()


def _profile_choices() -> list:
    choices = []
    for key, profile in config.SCAN_PROFILES.items():
        name, text = PROFILE_TEXT.get(key, (profile["name"], profile["description"]))
        plugins = profile["plugins"]
        choices.append({"key": key, "name": name, "text": text, "count": len(plugins) if plugins else _scanner_count()})
    return choices


@app.route("/dashboard")
@app.route("/scanner")
@login_required
def dashboard():
    """New scan page. `?target=` fills in the address, for example from the landing page."""
    current_user = get_current_user()
    return render_template(
        "dashboard.html",
        active="scan",
        user=current_user,
        is_demo=config.MOCK_MODE,
        target=request.args.get("target", "").strip()[:500],
        recent_scans=_scan_rows(current_user, limit=5),
        profiles=_profile_choices(),
        local_targets=LOCAL_TARGETS,
    )


def _is_this_computer() -> bool:
    """True when the browser runs on the machine that hosts the dashboard. Setup links hold local paths."""
    if request.headers.get("X-Forwarded-For") or request.headers.get("Forwarded"):
        return False
    try:
        return ipaddress.ip_address(request.remote_addr or "").is_loopback
    except ValueError:
        return False


@app.route("/connect")
@login_required
def connect():
    """Set up an AI coding assistant to run scans through the MCP server."""
    return render_template("connect.html", active="connect", user=get_current_user(),
                           setup=setup_for_clients() if _is_this_computer() else None)


@app.route("/connect/test", methods=["POST"])
@login_required
def connect_test():
    """Start the MCP server once and report whether it answers."""
    if not _is_this_computer():
        return jsonify({"ok": False, "error": "Open this page on the computer that runs AutoSecAudit."}), 403
    try:
        return jsonify({"ok": True, "tools": count_server_tools()})
    except Exception:
        logger.exception("MCP server check failed")
        return jsonify({"ok": False, "error": "The MCP server did not answer. The website window shows why."}), 500


@app.route("/api/local-targets")
@login_required
def local_targets():
    """Which of the fixed test apps are running. Takes no input, so it cannot be used to probe other hosts."""
    def running(item):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(0.4)
            return s.connect_ex(("127.0.0.1", item["port"])) == 0

    with ThreadPoolExecutor(max_workers=len(LOCAL_TARGETS)) as pool:
        states = list(pool.map(running, LOCAL_TARGETS))
    return jsonify({"targets": [{**t, "running": up} for t, up in zip(LOCAL_TARGETS, states)]})


@app.route("/login", methods=["GET", "POST"])
def login():
    """User login endpoint supporting HTML form and AJAX JSON requests."""
    client_ip = _get_client_ip()
    raw_next = request.args.get("next") or request.form.get("next")

    if request.method == "POST":
        if request.is_json:
            data = request.get_json(silent=True) or {}
            identifier = data.get("identifier", "")
            password = data.get("password", "")
            raw_next = data.get("next") or raw_next
        else:
            identifier = request.form.get("identifier", "")
            password = request.form.get("password", "")

        next_url = _safe_next_url(raw_next)

        if not _reserve_login_attempt(client_ip):
            msg = "Too many failed login attempts. Please try again in 5 minutes."
            if request.is_json:
                return jsonify({"success": False, "message": msg}), 429
            return render_template("auth.html", mode="login", error=msg, form_data={"identifier": identifier}, next=next_url), 429

        ok, msg, user = auth.verify_user(identifier, password)
        if ok and user:
            _release_login_reservation(client_ip)
            session.permanent = True
            session["user_id"] = user["id"]
            session["username"] = user["username"]
            session["sid"] = auth.new_session_id()
            if request.is_json:
                return jsonify({"success": True, "message": "Login successful", "user": user, "redirect": next_url})
            return redirect(next_url)
        else:
            if request.is_json:
                return jsonify({"success": False, "message": msg}), 401
            return render_template("auth.html", mode="login", error=msg, form_data={"identifier": identifier}, next=next_url), 401

    # GET request
    next_url = _safe_next_url(raw_next)
    if get_current_user():
        return redirect(next_url)
    return render_template("auth.html", mode="login", next=next_url)


@app.route("/register", methods=["GET", "POST"])
def register():
    """User registration endpoint supporting HTML form and AJAX JSON requests."""
    raw_next = request.args.get("next") or request.form.get("next")
    next_url = _safe_next_url(raw_next)
    allow_reg = os.environ.get("AUTOSEC_ALLOW_REGISTRATION", "").lower() in ("true", "1", "yes")
    if not allow_reg:
        msg = "Registration is disabled."
        if request.is_json:
            return jsonify({"success": False, "message": msg}), 403
        if request.method == "POST":
            return render_template("auth.html", mode="register", error=msg, next=next_url), 403
        return render_template("auth.html", mode="register", error=msg, next=next_url), 403

    if request.method == "POST":
        if request.is_json:
            data = request.get_json(silent=True) or {}
            username = data.get("username", "")
            email = data.get("email", "")
            password = data.get("password", "")
            full_name = data.get("full_name", "")
            raw_next = data.get("next") or raw_next
        else:
            username = request.form.get("username", "")
            email = request.form.get("email", "")
            password = request.form.get("password", "")
            full_name = request.form.get("full_name", "")

        next_url = _safe_next_url(raw_next)

        ok, msg, user = auth.create_user(username, email, password, full_name=full_name, role="developer")
        if ok and user:
            session.permanent = True
            session["user_id"] = user["id"]
            session["username"] = user["username"]
            session["sid"] = auth.new_session_id()
            if request.is_json:
                return jsonify({"success": True, "message": "Account created successfully", "user": user, "redirect": next_url})
            return redirect(next_url)
        else:
            if request.is_json:
                return jsonify({"success": False, "message": msg}), 400
            return render_template("auth.html", mode="register", error=msg, form_data={"username": username, "email": email, "full_name": full_name}, next=next_url)

    # GET request
    if get_current_user():
        return redirect(next_url)
    return render_template("auth.html", mode="register", next=next_url)


@app.route("/logout", methods=["POST"])
def logout():
    """Log out user: revoke this session id server-side (so a copied cookie stops working) and clear it."""
    auth.revoke_session(session.get("sid"))
    session.clear()
    return redirect(url_for("index"))


@app.route("/api/auth/status")
def auth_status():
    """Return JSON authentication status of current session."""
    user = get_current_user()
    if user:
        return jsonify({"authenticated": True, "user": user})
    return jsonify({"authenticated": False, "user": None})


@app.route("/history")
@login_required
def history():
    """Every scan this user may see, with severity totals and the trend over time."""
    current_user = get_current_user()
    scans = _scan_rows(current_user)[::-1]  # oldest first: the chart reads left to right
    totals = {f"total_{key}": sum(s[key] for s in scans) for key in ("critical", "high", "medium", "low", "info")}
    return render_template("history.html", active="history", user=current_user, scans=scans,
                           total_findings=sum(s["total"] for s in scans), **totals)


# ---------------------------------------------------------------------------
# SSE: Async scan with real-time progress streaming
# ---------------------------------------------------------------------------
def _run_scan_background(scan_id: str, target: str, previous_path: str = None, openapi_path: str = None, profile: str = "full", skip_reachability: bool = False, login_user: str = None, login_pass: str = None, login_url: str = None, is_demo: bool = True, webhook: str = None):
    """Run a scan in a background thread, pushing progress events to subscribers."""
    with scan_jobs_lock:
        job = scan_jobs.get(scan_id)
    if not job:
        logger.warning(f"Scan job {scan_id} not found in store, aborting background scan")
        return

    def emit(stage, message, progress=0, detail="", status=None):
        if check_cancelled():
            raise ScanCancelledError("Scan cancelled during execution")
        if job.get("status") in ("error", "cancelled"):
            return
        if status == "done":
            with scan_jobs_lock:
                if check_cancelled():
                    raise ScanCancelledError("Scan cancelled during execution")
                _emit_job_event(job, stage, message, progress, detail, status=status)
        else:
            _emit_job_event(job, stage, message, progress, detail, status=status)

    def check_cancelled():
        return job.get("status") in ("error", "cancelled")

    with scan_jobs_lock:
        if check_cancelled():
            logger.warning(f"Scan {scan_id} is already in error/cancelled state, aborting")
            return
        job["status"] = "running"

    try:
        req = ScanRequest(
            target=target,
            profile=profile,
            mock_mode=is_demo,
            skip_reachability=skip_reachability,
            reachability_timeout=2.5,
            login_user=login_user,
            login_pass=login_pass,
            login_url=login_url,
            openapi_spec=openapi_path,
            previous_report=previous_path,
            progress_callback=emit,
            cancel_check=check_cancelled,
            owner=job.get("owner"),
            webhook=webhook,
        )

        try:
            with scan_jobs_lock:
                if check_cancelled():
                    if job.get("status") != "error":
                        job["status"] = "cancelled"
                    return
            report, paths = run_scan_pipeline(req)
            with scan_jobs_lock:
                if check_cancelled():
                    if job.get("status") != "error":
                        job["status"] = "cancelled"
                    if paths:
                        for p in [getattr(paths, "json_path", None), getattr(paths, "html_path", None), getattr(paths, "json", None), getattr(paths, "html", None)]:
                            if p and os.path.exists(p):
                                try:
                                    os.remove(p)
                                except OSError:
                                    pass
                    return
                report_name = Path(paths.json).stem.replace("scan_", "").replace("report_", "")
                job["report_name"] = report_name
        except ScanCancelledError:
            logger.warning(f"Scan {scan_id} cancelled or timed out; halting.")
            with scan_jobs_lock:
                if job.get("status") != "error":
                    job["status"] = "cancelled"
            return

    except Exception as e:
        if check_cancelled():
            logger.warning(f"Scan {scan_id} already marked error or cancelled: {e}")
            return
        logger.error(f"Async scan failed: {e}")
        job["error"] = str(e)
        emit("error", f"Scan failed: {str(e)}", 0, status="error")
    finally:
        if job.get("status") in ("error", "cancelled"):
            pass
        elif job.get("status") in ("starting", "running"):
            job["error"] = "Scan terminated unexpectedly"
            _emit_job_event(job, "error", "Scan terminated unexpectedly", 0, status="error")
        for tmp_path in [previous_path, openapi_path]:
            if tmp_path and os.path.exists(tmp_path):
                try:
                    os.remove(tmp_path)
                except OSError:
                    pass


@app.route("/scan/async", methods=["POST"])
@login_required
def scan_async():
    """Start a scan in the background, return a scan_id for SSE streaming."""
    _cleanup_stale_jobs()
    current_user = get_current_user()
    target = request.form.get("target", "").strip()
    if not target:
        return jsonify({"error": "Target is required"}), 400

    allowed, reason = is_target_allowed(target)
    if not allowed:
        return jsonify({"error": reason}), 403

    # Differentiate Demo Mode vs Real Mode
    form_mode = request.form.get("mode", "").strip().lower()
    mock_param = request.form.get("mock_mode", "").strip().lower()
    skip_reachability = request.form.get("skip_reachability", "false").lower() in ("true", "1")

    if form_mode == "demo" or mock_param in ("true", "1"):
        is_demo = True
    elif form_mode == "real" or mock_param in ("false", "0"):
        is_demo = False
    else:
        is_demo = False  # Omitted mode parameter defaults to Real Mode validation

    login_user = request.form.get("login_user", "").strip() or None
    login_pass = request.form.get("login_pass", "").strip() or None
    login_url = request.form.get("login_url", "").strip() or None
    webhook = (request.get_json(silent=True) or {}).get("webhook") if request.is_json else request.form.get("webhook", "").strip() or None

    if is_demo:
        login_user = None
        login_pass = None
        login_url = None
    elif login_url:
        from core.authenticator import validate_login_url
        valid, err_msg = validate_login_url(login_url, target)
        if not valid:
            return jsonify({"error": err_msg}), 400

    # Target presence check ONLY in Real Mode; completely bypassed in Demo Mode!
    if not is_demo and not skip_reachability:
        reachable, reach_msg = check_target_reachable(target, timeout=2.5)
        if not reachable:
            logger.warning(f"Scan rejected - target unreachable in real mode: {target} ({reach_msg})")
            return jsonify({
                "error": f"Target is offline or unreachable: {reach_msg} A live scan needs the target to be running."
            }), 400

    profile = request.form.get("profile", "full").strip() or "full"
    owner = current_user["id"] if current_user else None

    request_id = request.form.get("request_id", "").strip()[:64]

    scan_id = str(uuid.uuid4())[:8]
    cond = threading.Condition()
    job_dict = {
        "status": "starting",
        "target": target,
        "profile": profile,
        "owner": owner,
        "request_id": request_id,
        "events": [],
        "condition": cond,
        "report_name": None,
        "error": None,
        "created_at": time.time(),
        "thread": None,
    }

    # The page repeats a request whose connection was lost; the repeat gets the scan that already started.
    # Looking for it and reserving a slot is one step, so two copies arriving together start one scan.
    with _scan_start_lock:
        if request_id:
            with scan_jobs_lock:
                for existing_id, job in scan_jobs.items():
                    if job.get("request_id") == request_id and job.get("owner") == owner:
                        return jsonify({"scan_id": existing_id, "profile": job.get("profile"), "mode": "demo" if is_demo else "real"})
        reserved, active, limit = _scan_executor.try_reserve(scan_id, job_dict)
    if not reserved:
        return jsonify({
            "error": f"Concurrent scan limit reached ({active}/{limit}). Please wait for active scans to complete."
        }), 429

    previous_path = None
    openapi_path = None

    try:
        previous_file = request.files.get("previous_report")
        if previous_file and previous_file.filename:
            import tempfile
            filename = secure_filename(previous_file.filename)
            with tempfile.NamedTemporaryFile(delete=False, dir=config.DATA_DIR, prefix=f"temp_prev_{filename}_", suffix=".json") as tmp:
                previous_file.save(tmp.name)
                previous_path = tmp.name

        openapi_file = request.files.get("openapi_spec")
        if openapi_file and openapi_file.filename:
            import tempfile
            filename = secure_filename(openapi_file.filename)
            with tempfile.NamedTemporaryFile(delete=False, dir=config.DATA_DIR, prefix=f"temp_openapi_{filename}_", suffix=".json") as tmp:
                openapi_file.save(tmp.name)
                openapi_path = tmp.name

        _scan_executor.submit(
            scan_jobs[scan_id],
            _run_scan_background,
            scan_id, target, previous_path, openapi_path, profile,
            skip_reachability, login_user, login_pass, login_url, is_demo,
            webhook
        )

        return jsonify({"scan_id": scan_id, "profile": profile, "mode": "demo" if is_demo else "real"})

    except Exception as e:
        logger.error(f"Failed to initialize async scan: {e}", exc_info=True)
        with scan_jobs_lock:
            scan_jobs.pop(scan_id, None)
        for tmp in [previous_path, openapi_path]:
            if tmp and os.path.exists(tmp):
                try:
                    os.remove(tmp)
                except OSError:
                    pass
        return jsonify({"error": f"Failed to initialize scan: {str(e)}"}), 500


@app.route("/scan/progress/<scan_id>")
@login_required
def scan_progress(scan_id):
    """SSE endpoint — streams scan progress events."""
    current_user = get_current_user()
    with scan_jobs_lock:
        job = scan_jobs.get(scan_id)
    if not job or not _can_access_job(current_user, job):
        return "Scan not found", 404

    last_event_id_hdr = request.headers.get("Last-Event-ID") or request.args.get("last_event_id")
    start_id = 0
    if last_event_id_hdr:
        try:
            start_id = int(last_event_id_hdr)
        except (ValueError, TypeError):
            start_id = 0

    def event_stream():
        cond = job.get("condition")
        if cond is None:
            events = job.get("events", [])
            for event in events:
                if event.get("id", 0) > start_id:
                    ev_id = event.get("id", 1)
                    data = json.dumps(event)
                    yield f"id: {ev_id}\ndata: {data}\n\n"
            return

        cursor = 0
        with cond:
            events = job.get("events", [])
            while cursor < len(events) and events[cursor].get("id", 0) <= start_id:
                cursor += 1

        while True:
            events_to_send = []
            is_done = False
            with cond:
                events = job.get("events", [])
                while cursor < len(events):
                    ev = events[cursor]
                    cursor += 1
                    events_to_send.append(ev)
                    if ev.get("stage") in ("done", "error", "cancelled") or ev.get("status") in ("done", "error", "cancelled"):
                        is_done = True
                        break

                if not events_to_send:
                    notified = cond.wait(timeout=15)
                    if not notified:
                        events_to_send = None

            if events_to_send:
                for event in events_to_send:
                    ev_id = event.get("id", cursor)
                    data = json.dumps(event)
                    yield f"id: {ev_id}\ndata: {data}\n\n"
                if is_done:
                    break
            elif events_to_send is None:
                yield ": keepalive\n\n"

    return Response(
        event_stream(),
        mimetype="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "X-Accel-Buffering": "no",
        },
    )


@app.route("/scan/status/<scan_id>")
@login_required
def scan_status(scan_id):
    """The page asks here when the progress stream breaks. `?after=` is the last event it has shown."""
    current_user = get_current_user()
    with scan_jobs_lock:
        job = scan_jobs.get(scan_id)
    if not job or not _can_access_job(current_user, job):
        return jsonify({"error": "Scan not found"}), 404
    return jsonify({
        "status": job["status"],
        "target": job["target"],
        "report_name": job["report_name"],
        "error": job["error"],
        # copied first: the scan keeps adding events while this runs
        "events": [e for e in list(job.get("events", [])) if e["id"] > request.args.get("after", 0, type=int)],
    })


@app.route("/scan/cancel/<scan_id>", methods=["POST"])
@login_required
def cancel_scan(scan_id):
    """Cancel a running scan job (AUD-81)."""
    current_user = get_current_user()
    with scan_jobs_lock:
        job = scan_jobs.get(scan_id)
        if not job:
            return jsonify({"error": "Scan job not found", "status": "not_found"}), 404

        if not _can_access_job(current_user, job):
            return jsonify({"error": "Scan job not found", "status": "not_found"}), 404

        current_status = job.get("status")
        if current_status in ("done", "error"):
            return jsonify({"error": f"Scan has already finished ({current_status})", "status": current_status}), 409

        if current_status == "cancelled":
            return jsonify({"status": "cancelled", "message": "Scan already cancelled"}), 200

        job["status"] = "cancelled"
        if job.get("stop_event"):
            try:
                job["stop_event"].set()
            except Exception as e:
                logger.warning(f"Error setting stop_event for job {scan_id}: {e}")

        _emit_job_event(job, "cancelled", "Scan cancelled by user", progress=0, status="cancelled")

    return jsonify({"status": "cancelled", "scan_id": scan_id}), 200






def _report_not_found(report_id: str):
    return render_template("not_found.html", active="history", user=get_current_user(), report_id=report_id), 404


def _resolve_report_data(report_id: str):
    """Resolve report JSON data and normalized clean ID across exact known filename patterns."""
    if not report_id or report_id in ("undefined", "null"):
        return None, None
    _validate_report_id(report_id)
    clean_id = report_id.replace("scan_", "").replace("report_", "").replace(".json", "").replace(".html", "").replace(".pdf", "")
    
    candidate_paths = [
        f"{config.REPORTS_DIR}/scan_{clean_id}.json",
        f"{config.REPORTS_DIR}/scan_{report_id}.json",
        f"{config.REPORTS_DIR}/{report_id}.json",
        f"{config.REPORTS_DIR}/report_{clean_id}.json",
        f"{config.REPORTS_DIR}/report_{report_id}.json",
        f"{config.REPORTS_DIR}/{clean_id}.json",
    ]
    for cp in candidate_paths:
        if os.path.exists(cp):
            data = load_json(cp)
            if data:
                return data, clean_id

    return None, clean_id


_triage_lock = threading.Lock()


def _get_triage_path(report_id: str) -> Path:
    clean = report_id.replace("scan_", "").replace("report_", "").replace(".triage", "").replace(".json", "").replace(".html", "")
    triage_dir = Path(config.REPORTS_DIR) / "triage"
    triage_dir.mkdir(parents=True, exist_ok=True)
    return triage_dir / f"{clean}.json"


@app.route("/report/<report_id>")
@login_required
def view_report(report_id):
    current_user = get_current_user()
    if not report_id or report_id in ("undefined", "null", "latest"):
        import glob
        reports = sorted(glob.glob(f"{config.REPORTS_DIR}/scan_*.json"), reverse=True)
        for rep_path in reports:
            data = load_json(rep_path)
            if data and _can_access_report(current_user, data):
                latest_id = Path(rep_path).stem.replace("scan_", "")
                return redirect(url_for("view_report", report_id=latest_id))
        return _report_not_found("latest")
        
    _validate_report_id(report_id)
    clean_id = report_id.replace("scan_", "").replace("report_", "").replace(".json", "").replace(".html", "")
    
    report_data, resolved_id = _resolve_report_data(report_id)
    
    if not report_data:
        if current_user and current_user.get("role") == "admin":
            # Check if pre-rendered HTML file exists (admin only for owner-less HTML)
            html_candidates = [
                f"{config.REPORTS_DIR}/report_{clean_id}.html",
                f"{config.REPORTS_DIR}/{report_id}.html",
                f"{config.REPORTS_DIR}/{clean_id}.html",
            ]
            for hp in html_candidates:
                if os.path.exists(hp):
                    with open(hp, "r", encoding="utf-8") as f:
                        return f.read()
        return _report_not_found(report_id)

    if not _can_access_report(current_user, report_data):
        return _report_not_found(report_id)
    
    report_data = _enrich_report_data(report_data)

    if not report_data.get("summary") or not isinstance(report_data.get("summary"), dict):
        findings = report_data.get("all_findings") or report_data.get("findings") or []
        crit = sum(1 for f in findings if isinstance(f, dict) and (f.get("severity") or "").upper() == "CRITICAL")
        high = sum(1 for f in findings if isinstance(f, dict) and (f.get("severity") or "").upper() == "HIGH")
        med = sum(1 for f in findings if isinstance(f, dict) and (f.get("severity") or "").upper() == "MEDIUM")
        low = sum(1 for f in findings if isinstance(f, dict) and (f.get("severity") or "").upper() == "LOW")
        info = sum(1 for f in findings if isinstance(f, dict) and (f.get("severity") or "").upper() in ("INFO", "INFORMATIONAL"))
        report_data["summary"] = {
            "total": len(findings),
            "critical": crit,
            "high": high,
            "medium": med,
            "low": low,
            "info": info
        }

    clean_report_id = resolved_id or clean_id
    triage_path = _get_triage_path(clean_report_id)
    triage_data = {}
    if triage_path.exists():
        with _triage_lock:
            try:
                loaded = load_json(str(triage_path))
                if isinstance(loaded, dict):
                    triage_data = loaded
            except Exception as e:
                logger.warning(f"Failed to load triage data from {triage_path}: {e}")

    triaged_count = 0
    all_findings = report_data.get("all_findings") or report_data.get("findings") or []
    for f in all_findings:
        if not isinstance(f, dict):
            continue
        fid = f.get("id")
        if fid and fid in triage_data:
            entry = triage_data[fid]
            f["triage_state"] = entry.get("state", "open")
            f["triage_note"] = entry.get("note", "")
            f["triage_updated_at"] = entry.get("updated_at")
            f["triage_user"] = entry.get("user")
        else:
            f["triage_state"] = "open"
            f["triage_note"] = ""
        if f.get("triage_state") in ("false_positive", "accepted_risk"):
            triaged_count += 1

    template_path = Path(__file__).parent.parent / "reports" / "templates" / "report.html"
    with open(template_path, "r", encoding="utf-8") as f:
        template_content = f.read()

    from flask_wtf.csrf import generate_csrf
    csrf_token_val = generate_csrf()

    from jinja2 import Environment, select_autoescape
    env = Environment(autoescape=select_autoescape(default=True, default_for_string=True))
    template = env.from_string(template_content)
    html = template.render(
        report=report_data,
        report_id=clean_report_id,
        csrf_token=csrf_token_val,
        triaged_count=triaged_count,
        triage_data=triage_data,
        user=get_current_user(),
        **page_assets()
    )

    return html


@app.route("/report/<report_id>/triage", methods=["POST"])
@login_required
def triage_finding(report_id):
    """Update finding triage status (AUD-79)."""
    if not REPORT_ID_PATTERN.match(report_id):
        return jsonify({"error": "Invalid report ID"}), 400

    current_user = get_current_user()
    report_data, resolved_id = _resolve_report_data(report_id)
    if not report_data:
        return jsonify({"error": "Report not found"}), 404

    if not _can_access_report(current_user, report_data):
        return jsonify({"error": "Forbidden"}), 403

    clean_id = resolved_id or report_id.replace("scan_", "").replace("report_", "").replace(".json", "").replace(".html", "")

    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return jsonify({"error": "Invalid payload format. Expected JSON object."}), 400

    finding_id = payload.get("finding_id")
    if not isinstance(finding_id, str):
        return jsonify({"error": "Invalid finding_id format. Expected string."}), 400

    state = payload.get("state")
    note = payload.get("note", "")

    if not state or state not in ("open", "false_positive", "accepted_risk"):
        return jsonify({"error": "Invalid state. Must be 'open', 'false_positive', or 'accepted_risk'."}), 400

    if not isinstance(note, str) or len(note) > 500:
        return jsonify({"error": "Note must be a string of at most 500 characters."}), 400

    all_findings = report_data.get("all_findings") or report_data.get("findings") or []
    finding_ids = {f.get("id") for f in all_findings if isinstance(f, dict) and f.get("id")}
    if not finding_id or finding_id not in finding_ids:
        return jsonify({"error": "Finding ID not found in report."}), 400

    triage_path = _get_triage_path(clean_id)

    with _triage_lock:
        triage_map = {}
        if triage_path.exists():
            try:
                loaded = load_json(str(triage_path))
                if isinstance(loaded, dict):
                    triage_map = loaded
                else:
                    return jsonify({"error": "Corrupted triage file"}), 500
            except Exception as e:
                logger.error(f"Failed to read triage data from {triage_path}: {e}")
                return jsonify({"error": "Failed to read triage data"}), 500

        triage_map[finding_id] = {
            "state": state,
            "note": note,
            "updated_at": time.time(),
            "user": current_user.get("username") if current_user else None,
        }

        try:
            triage_dir = triage_path.parent
            triage_dir.mkdir(parents=True, exist_ok=True)
            with tempfile.NamedTemporaryFile("w", dir=str(triage_dir), delete=False, encoding="utf-8") as tf:
                json.dump(triage_map, tf, indent=2)
                temp_name = tf.name
            os.replace(temp_name, str(triage_path))
        except Exception as e:
            logger.error(f"Failed to save triage data: {e}")
            if "temp_name" in locals() and os.path.exists(temp_name):
                try:
                    os.remove(temp_name)
                except OSError:
                    pass
            return jsonify({"error": "Failed to save triage state"}), 500

    return jsonify({
        "status": "ok",
        "state": state,
        "finding_id": finding_id,
        "note": note
    }), 200


@app.route("/compare/<older_id>/<newer_id>")
@login_required
def compare_scans(older_id, newer_id):
    """Compare two scans for delta analysis (AUD-80)."""
    current_user = get_current_user()
    if not REPORT_ID_PATTERN.match(older_id) or not REPORT_ID_PATTERN.match(newer_id):
        abort(404, description="Invalid scan identifier")

    older_data, older_clean = _resolve_report_data(older_id)
    newer_data, newer_clean = _resolve_report_data(newer_id)

    if not older_data or not newer_data:
        abort(404, description="Report not found")

    if not _can_access_report(current_user, older_data) or not _can_access_report(current_user, newer_data):
        abort(404, description="Report not found")

    from intelligence.delta import DeltaAnalyzer
    analyzer = DeltaAnalyzer()

    newer_findings = newer_data.get("all_findings") or newer_data.get("findings") or []
    delta = analyzer.compare_with_dict(newer_findings, older_data)
    levels = ("critical", "high", "medium", "low")
    for name in ("new_issues", "fixed_issues", "unchanged_issues"):
        delta[name].sort(key=lambda f: (levels.index(s) if (s := str(f.get("severity")).lower()) in levels else len(levels), str(f.get("title"))))

    target_older = older_data.get("target", "Unknown")
    target_newer = newer_data.get("target", "Unknown")
    targets_differ = (target_older != target_newer)

    date_older = older_data.get("timestamp") or older_data.get("created_at") or "Unknown"
    date_newer = newer_data.get("timestamp") or newer_data.get("created_at") or "Unknown"

    return render_template(
        "compare.html",
        older_id=older_clean or older_id,
        newer_id=newer_clean or newer_id,
        older_report=older_data,
        newer_report=newer_data,
        target_older=target_older,
        target_newer=target_newer,
        targets_differ=targets_differ,
        date_older=date_older,
        date_newer=date_newer,
        delta=delta,
        active="history",
        user=current_user
    )


@app.route("/download/<report_id>")
@login_required
def download_report(report_id):
    if not report_id or report_id in ("undefined", "null"):
        abort(404, description="Invalid report ID.")
    
    current_user = get_current_user()
    report_data, resolved_id = _resolve_report_data(report_id)
    if not report_data or not _can_access_report(current_user, report_data):
        abort(404, description="Report not found.")
        
    clean_id = resolved_id or report_id.replace("scan_", "").replace("report_", "").replace(".json", "").replace(".html", "")

    response = Response(
        json.dumps(report_data, indent=2),
        mimetype="application/json"
    )
    response.headers["Content-Type"] = "application/json"
    response.headers["Content-Disposition"] = f'attachment; filename="report_{clean_id}.json"'
    response.headers["X-Content-Type-Options"] = "nosniff"
    return response


@app.route("/download_pdf/<report_id>")
@login_required
def download_pdf_report(report_id):
    if not report_id or report_id in ("undefined", "null"):
        abort(404, description="Invalid report ID.")
        
    current_user = get_current_user()
    report_data, resolved_id = _resolve_report_data(report_id)
    if not report_data or not _can_access_report(current_user, report_data):
        abort(404, description="Report not found.")
    
    clean_id = resolved_id or report_id.replace("scan_", "").replace("report_", "").replace(".json", "").replace(".html", "").replace(".pdf", "")
    pdf_path = f"{config.REPORTS_DIR}/report_{clean_id}.pdf"
    
    try:
        generator = ReportGenerator()
        generator.generate_pdf(report_data, pdf_path)
    except Exception as e:
        logger.error(f"PDF generation failed: {e}", exc_info=True)
        abort(500, description=f"Failed to generate PDF report: {str(e)}")
    
    response = send_file(
        pdf_path,
        as_attachment=True,
        mimetype="application/pdf",
        download_name=f"report_{clean_id}.pdf"
    )
    response.headers["Content-Type"] = "application/pdf"
    response.headers["Content-Disposition"] = f'attachment; filename="report_{clean_id}.pdf"'
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Cache-Control"] = "no-cache, no-store, must-revalidate"
    return response


@app.route("/api/report/<report_id>/waf-rules")
@login_required
def export_waf_rules(report_id):
    if not report_id or report_id in ("undefined", "null"):
        abort(404, description="Invalid report ID.")
        
    current_user = get_current_user()
    report_data, resolved_id = _resolve_report_data(report_id)
    if not report_data or not _can_access_report(current_user, report_data):
        abort(404, description="Report not found.")
        
    clean_id = resolved_id or report_id.replace("scan_", "").replace("report_", "").replace(".json", "").replace(".html", "").replace(".pdf", "")
    from intelligence.recipes import get_fix_recipes
    findings = report_data.get("all_findings") or report_data.get("findings") or []
    
    waf_bundle = {
        "report_id": clean_id,
        "target": report_data.get("target"),
        "generated_by": "AutoSecAudit 2.0 WAF Exporter",
        "cloudflare_rules": [],
        "nginx_block": "# AutoSecAudit 2.0 Hardening Block\n"
    }
    
    for f in findings:
        rec = get_fix_recipes(f)
        waf_str = rec.get("waf")
        if waf_str and isinstance(waf_str, str) and waf_str.strip() and waf_str.strip() != "{}":
            try:
                parsed_rule = json.loads(waf_str)
                if parsed_rule:
                    waf_bundle["cloudflare_rules"].append(parsed_rule)
            except (json.JSONDecodeError, ValueError) as json_err:
                logger.warning(f"Failed to parse WAF recipe for finding '{f.get('title')}': {json_err}")
        nginx_block = rec.get("nginx", "")
        if nginx_block:
            waf_bundle["nginx_block"] += f"\n# Fix for: {f.get('title')}\n" + nginx_block + "\n"
        
    response = jsonify(waf_bundle)
    response.headers["Content-Disposition"] = f'attachment; filename="autosec_waf_{clean_id}.json"'
    response.headers["X-Content-Type-Options"] = "nosniff"
    return response


@app.route("/api/report/<report_id>/dev-ticket/<finding_id>")
@login_required
def export_dev_ticket(report_id, finding_id):
    current_user = get_current_user()
    report_data, _ = _resolve_report_data(report_id)
    if not report_data or not _can_access_report(current_user, report_data):
        abort(404, description="Report not found.")
        
    from intelligence.recipes import generate_dev_ticket_markdown
    findings = report_data.get("all_findings") or report_data.get("findings") or []
    matching = next((f for f in findings if str(f.get("id")) == str(finding_id) or str(f.get("title", "")).lower() == str(finding_id).lower()), None)
    
    if not matching:
        abort(404, description="Finding not found.")
        
    ticket_md = generate_dev_ticket_markdown(matching, target_url=str(report_data.get("target", "")))
    response = Response(ticket_md, mimetype="text/markdown")
    response.headers["Content-Disposition"] = f'attachment; filename="dev_ticket_{finding_id}.md"'
    return response


if __name__ == "__main__":
    app.run(debug=config.DEBUG, host=config.HOST, port=5000)
