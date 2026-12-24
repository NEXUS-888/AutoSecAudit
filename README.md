# AutoSecAudit

**A security scanner for web apps that shows its proof.** Point it at an app on your computer or private network. It crawls the app, tests it with 20 scanners, and reports each flaw with the request it sent, what the server answered, and how to fix it.

[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-3776ab)](https://www.python.org/downloads/)
[![Paper: IJARCCE 2026](https://img.shields.io/badge/paper-IJARCCE%202026-6b4ee6)](https://doi.org/10.17148/IJARCCE.2026.151070)
[![Works with MCP](https://img.shields.io/badge/works%20with-MCP-0c8f6a)](#ai-assistants)

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="ui/static/img/report-dark.webp">
  <img src="ui/static/img/report-light.webp" alt="A report open on a SQL injection finding: the list of findings on the left, and what the flaw means, the proof and the fix on the right">
</picture>

## Highlights

- **Real tests against a running app:** SQL injection, XSS, command injection, broken access control, SSRF and more, in web pages, JSON APIs and GraphQL.
- **Built to avoid false alarms:** suspicious responses are compared with normal ones, and slow responses are measured again before they count.
- **A report people can act on:** a grade and where to start, then one finding at a time with proof and a fix. Export as HTML, PDF, JSON, SARIF or JUnit.
- **Fits the way developers work:** fails a CI build on serious findings, compares scans to show what is new or fixed, and lets AI assistants scan, fix and re-test.
- **Safe by default:** it refuses to scan anything outside your computer and private networks.

## Quick start

You need Python 3.10 or newer. The project includes vulnerable practice apps, so you can try a real scan right away.

```bash
git clone https://github.com/NEXUS-888/AutoSecAudit.git
cd AutoSecAudit
python -m venv .venv
source .venv/bin/activate            # Windows: .venv\Scripts\activate
pip install -r requirements.txt

python tools/launcher.py all         # starts the website and two practice apps
```

The website opens by itself, and the terminal shows the password for the user `admin`. Pick **Testbed 1** and start the scan. It usually takes one to two minutes.

You can also scan from a second terminal, with the same environment active:

```bash
python main.py scan http://127.0.0.1:8080 --real
```

On Windows you can double-click the files in [`launch/`](launch) instead. For those, Docker and common problems, see [docs/SETUP.md](docs/SETUP.md).

## Screenshots

| A scan in progress | The report overview |
| :---: | :---: |
| <picture><source media="(prefers-color-scheme: dark)" srcset="docs/images/scan-dark.webp"><img src="docs/images/scan-light.webp" alt="A scan in progress, with a tile for each scanner that fills in as it finishes"></picture> | <picture><source media="(prefers-color-scheme: dark)" srcset="docs/images/overview-dark.webp"><img src="docs/images/overview-light.webp" alt="The report overview, with a grade, the number of findings by severity, and where to start"></picture> |

Both show a real scan of the included practice app.

## How it works

```mermaid
flowchart LR
    check["Address check<br/>private only"] --> crawl["Crawl<br/>pages, forms, APIs"]
    crawl --> attack["Test<br/>20 scanners"]
    attack --> verify["Verify<br/>compare, repeat"]
    verify --> explain["Explain<br/>merge, rate, fix"]
    explain --> report["Website, PDF"]
    explain --> ci["CI: SARIF, JUnit"]
    explain --> mcp["AI assistants"]
```

The harder problems and how they are solved:

| Problem | Approach | Code |
| :--- | :--- | :--- |
| A slow server looks like a successful `SLEEP(3)` injection | Measure normal response times first, pause the other scanners, then confirm the delay with a second round of requests | [`core/timing.py`](core/timing.py) |
| Pages change by themselves, so a different response proves little | Fetch the page more than once to learn how much it normally varies, and only accept larger differences | [`plugins/base_plugin.py`](plugins/base_plugin.py) |
| Injection points deep inside JSON bodies | Change one nested value at a time and keep the rest of the request valid | [`core/fuzzer.py`](core/fuzzer.py) |
| A scanner must never be aimed at someone else's server | Check every address a name resolves to, and check again on each redirect | [`core/utils.py`](core/utils.py), [`core/http_client.py`](core/http_client.py) |
| Reports contain text from hostile pages | Treat all of it as text, in the report, the PDF and the live view | [`reports/`](reports) |
| "What changed since the last scan?" | Give each finding a stable fingerprint, then sort into new, fixed and unchanged | [`intelligence/delta.py`](intelligence/delta.py) |

## Results

The benchmark scans two practice apps with known, planted flaws and compares the findings with the list. Each app was scanned five times.

| Practice app | Planted flaws | Found in every scan | False positives | Median time |
| :--- | :---: | :---: | :---: | :---: |
| [App 1](testbed/app.py) | 17 | 17 | 0 | 47 s |
| [App 2](testbed/app2.py), which also has 2 safe look-alikes | 8 | 8 | 0 | 57 s |

Merging duplicates turned 55 raw alerts into 43 findings. Nmap and Nikto were left out because they are separate programs.

**How to read this:** the apps were written together with the scanner, so the result shows that known flaws are not missed. It does not predict accuracy on other apps. Scan times also vary: in a separate test of 25 scans of App 1, five took about two to four minutes, and four of those missed some findings.

Run it yourself with `python -m benchmark.run_benchmark`. The method and lists for three outside apps are in [benchmark/README.md](benchmark/README.md), the repeated runs behind these numbers in [paper_experiments.py](benchmark/paper_experiments.py).

## The scanners

| Area | Scanner | Looks for |
| :--- | :--- | :--- |
| Injection | `SQLiScanner` | SQL injection: error-based, time-based and login bypass |
| | `XSSScanner` | Reflected cross-site scripting, and signs of DOM-based XSS |
| | `CommandInjectionScanner` | Operating system commands run from user input |
| | `SSTIScanner` | Template expressions evaluated by the server |
| | `PathTraversalScanner` | Reading files outside the web folder |
| | `SSRFScanner` | Making the server fetch an address of your choice |
| | `OpenRedirectScanner` | Redirects to any website |
| Access and sessions | `AuthScanner` | Default passwords, weak password rules, missing login limits, open admin pages |
| | `BOLAIdorScanner` | Reading another user's data by changing an ID |
| | `CSRFScanner` | Forms without a CSRF token, cookies without SameSite |
| | `JWTScanner` | Tokens with `alg=none` or without an expiry date |
| | `CORSScanner` | Other websites allowed to read responses |
| APIs | `APIAbuseScanner` | Mass assignment, too much data in responses, admin functions open to anyone |
| | `GraphQLScanner` | Open introspection, injection through query arguments |
| Setup | `MisconfigScanner` | Missing security headers, unsafe cookies, risky HTTP methods |
| | `SecretExposureScanner` | Exposed `.env` files, Git data and keys |
| | `DirBruteScanner` | Hidden folders, backups and admin pages |
| | `SSLTLSScanner` | Old TLS versions, missing HSTS |
| | `NmapPlugin` | Open ports (needs [Nmap](https://nmap.org)) |
| | `NiktoPlugin` | Known web server problems (needs [Nikto](https://github.com/sullo/nikto)) |

Choose a smaller set with `--profile`:

| Profile | Scanners | For |
| :--- | :---: | :--- |
| `full` | 20 | Everything |
| `owasp` | 11 | The main OWASP Top 10 risks |
| `api` | 8 | REST and GraphQL APIs |
| `recon` | 6 | A first look: ports, headers, TLS and exposed files |

To add a scanner, put a class that extends [`BaseScanner`](plugins/base_plugin.py) in `plugins/`. The engine finds it by itself.

## Using it

### Command line

```bash
python main.py scan http://127.0.0.1:3000 --real --profile api           # smaller scan
python main.py scan http://127.0.0.1:3000 --real --openapi swagger.json  # test every endpoint in the spec
python main.py scan http://127.0.0.1:3000 --real --previous old.json     # what is new or fixed
python main.py scan http://127.0.0.1:3000 --real --headers "Authorization: Bearer TOKEN"
```

`--real` sends real requests. `--mock` shows sample findings without contacting the target, and its report says so. `python main.py scan --help` lists every option.

To scan the pages behind a login, give an account of the target app:

```bash
export AUTOSEC_LOGIN_PASS="the-password"     # or use --login-pass
python main.py scan http://127.0.0.1:3000 --real --login-user admin --login-url /login
```

In Git Bash on Windows, put `MSYS_NO_PATHCONV=1` before the command. Otherwise Git Bash turns `/login` into a Windows path.

### CI

```bash
python main.py scan http://127.0.0.1:8080 --real --fail-on high --sarif scan.sarif --junit scan.xml
```

`--fail-on high` fails the build on high or critical findings. SARIF files show up in GitHub code scanning. There is a complete workflow in [autosec-scan.example.yml](.github/workflows/autosec-scan.example.yml).

### AI assistants

AutoSecAudit includes an [MCP](https://modelcontextprotocol.io) server, so assistants such as Claude Code, Cursor and VS Code can use it. The **Connect AI** page on the website has the setup for each one. Then ask, for example:

> Scan http://127.0.0.1:8080 with AutoSecAudit, fix the most serious finding in my code, and verify that the fix works.

| Tool | What it does |
| :--- | :--- |
| `autosec_scan` | Runs a scan and returns the grade and the worst findings |
| `autosec_get_findings` | Returns findings with explanation and proof |
| `autosec_get_fix_recipe` | Returns example fixes for Node.js, Python, Nginx and web application firewalls |
| `autosec_verify_fix` | Tests again for one type of flaw |

## Built with

Python, Flask, Jinja2, Requests, ReportLab and SQLite. The website uses plain JavaScript and CSS without a build step, and gets live progress over server-sent events.

| Folder | Contents |
| :--- | :--- |
| [`core/`](core) | Engine, crawler, HTTP client, timing checks |
| [`plugins/`](plugins) | The scanners |
| [`intelligence/`](intelligence) | Explanations, fixes, grading, standards, comparing scans |
| [`ui/`](ui), [`reports/`](reports) | Website, HTML and PDF reports |
| [`mcp_server.py`](mcp_server.py) | Server for AI assistants |
| [`testbed/`](testbed), [`benchmark/`](benchmark) | Practice apps and accuracy benchmark |
| [`tests/`](tests), [`audit/`](audit) | Automated tests, browser checks for layout and accessibility |
| [`docs/`](docs), [`academic/`](academic) | Setup and design notes, paper and presentations |

## Tests

```bash
python run_tests.py                       # more than 750 tests, in parallel
python -m unittest tests.test_engine      # one module
```

The tests start the practice apps and scan them for real. They also cover accounts, access to other users' reports, and hostile text in reports.

## Configuration

**Accounts:** the first user is `admin`. The launcher shows a random password on the first start, or you can choose one with `AUTOSEC_ADMIN_PASSWORD`. If you run `python main.py server` directly without setting it, a password made with `secrets.token_urlsafe` is printed to `stderr` at the first sign-in attempt.

**Sign-up:** `python main.py server` and the launcher let new users create an account. They only see their own scans. To turn sign-up off, set `AUTOSEC_ALLOW_REGISTRATION` to `false` or start the server with `--disable-registration`.

<details>
<summary><b>All settings</b> (environment variables)</summary>

| Variable | Default | Purpose |
| :--- | :--- | :--- |
| `AUTOSEC_HOST` | `127.0.0.1` (`0.0.0.0` in Docker) | Network interface address the Flask dashboard server binds to. |
| `AUTOSEC_DEBUG` | `false` | Enables Flask debug mode when set to `true` (disabled in production). |
| `AUTOSEC_LOG_LEVEL` | `INFO` | Logging verbosity level (`DEBUG`, `INFO`, `WARNING`, `ERROR`, `CRITICAL`). |
| `AUTOSEC_MOCK_MODE` | `true` (`false` in Docker image) | Runs scanners in simulated mock mode when `true`; live HTTP probing when `false`. |
| `AUTOSEC_DATA_DIR` | `./data` | Base directory for SQLite databases (`users.db`), persisted secret key, and scan reports. |
| `AUTOSEC_SECRET_KEY` | Auto-generated in `<DATA_DIR>/.secret_key` | Flask session signing secret key (persisted across restarts with `0600` permissions). |
| `AUTOSEC_COOKIE_SECURE` | Auto-detected (`true` on HTTPS) | Controls the `Secure` attribute on session cookies (`true` / `false`). |
| `AUTOSEC_ADMIN_PASSWORD` | Generated via `secrets.token_urlsafe(16)` | Initial password for the seeded `admin` account on first database initialization. |
| `AUTOSEC_ALLOW_REGISTRATION` | `true` with `main.py server`, otherwise `false` | Lets new users create an account at `/register`. |
| `AUTOSEC_LOGIN_PASS` | *(unset)* | Fallback password for authenticated target scanning when `--login-user` is used without `--login-pass`. |
| `AUTOSEC_HTTP_TIMEOUT` | `10` | Per-request connect/read timeout in seconds for scanner HTTP probes. |
| `AUTOSEC_SCAN_TIMEOUT` | `300` | Maximum overall wall-clock timeout in seconds for a single plugin execution. |
| `AUTOSEC_SCAN_DEADLINE_SECONDS` | `300` | Overall wall-clock deadline in seconds for the entire scan execution (range `30`–`3600`). |
| `AUTOSEC_THREAD_COUNT` | `4` | Number of concurrent worker threads used by the scan engine `ThreadPoolExecutor`. |
| `AUTOSEC_MAX_RESPONSE_BYTES` | `5242880` (5 MiB) | Maximum HTTP response body size read by `core/http_client.py` before truncation. |
| `AUTOSEC_MAX_REQUEST_SECONDS` | `30` | Hard wall-clock deadline in seconds for streaming an individual HTTP response. |
| `AUTOSEC_CRAWL_MAX_PAGES` | `100` | Maximum number of pages visited by `WebCrawler` per crawl session (range `1`–`500`). |
| `AUTOSEC_CRAWL_MAX_DEPTH` | `4` | Maximum link traversal depth for `WebCrawler` BFS discovery (range `1`–`8`). |
| `AUTOSEC_CRAWL_MAX_SECONDS` | `60` | Maximum wall-clock time in seconds for a `WebCrawler` session before stopping (range `5`–`600`). |
| `AUTOSEC_MAX_FORMS_PER_PLUGIN` | `20` | Maximum number of discovered forms an injection plugin will probe per scan (range `1`–`100`). |
| `AUTOSEC_MAX_FIELDS_PER_FORM` | `6` | Maximum number of fields probed per form, most promising first (range `1`–`30`). |
| `AUTOSEC_MAX_LOGIN_PROBE_REQUESTS` | `25` | Maximum number of candidate login probe requests sent per scan. |
| `AUTOSEC_MAX_CONCURRENT_SCANS` | `2` | Maximum number of simultaneous active dashboard background scans (`HTTP 429` when exceeded). |
| `AUTOSEC_SCAN_JOB_TTL` | `3600` | Time-to-live in seconds for completed/failed async scan jobs before eviction. |
| `AUTOSEC_NMAP_PATH` | `nmap` (or Windows Nmap path) | Path to the `nmap` executable used by `NmapPlugin`. |
| `AUTOSEC_NMAP_FULL_SCAN` | `false` | Enables `-sV -O --script vuln` full Nmap scanning when `true` (uses fast `-F` scan by default). |
| `AUTOSEC_NIKTO_PATH` | `nikto` | Path to the `nikto` executable used by `NiktoPlugin`. |
| `AUTOSEC_ENABLE_METADATA_PROBES` | `false` | Opt-in flag allowing `SSRFScanner` to probe cloud metadata endpoints (`169.254.169.254`, etc.). |

The command injection scanner proves a flaw by printing one of these harmless markers: `AUTOSEC_RCE_TEST`, `AUTOSEC_42_RCE`, `AUTOSEC_INERT_PROBE`.

</details>

## Limits

- It only scans private networks and your own computer. That is on purpose. Only scan apps you are allowed to test.
- Automated scans miss flaws in business logic. This does not replace a manual security test.
- The fixes are examples for common cases. A developer or an AI assistant has to apply them.
- A host name is checked when a request starts, so a DNS answer that changes right after is not caught.

## Paper and team

AutoSecAudit was built at the Department of Computer Science and Engineering, Don Bosco Institute of Technology, Bengaluru, and published in a peer-reviewed journal:

> Kodi Vishruth Aithal, Thilak N, Vinaya Kumar B, Vishal Gowda B, Ranjitha R. **AutoSecAudit: An Extensible Multi-Scanner Orchestration Framework with AI-Assisted Remediation Guidance, Precision Fuzzing, and Delta Auditing in DevSecOps.** *IJARCCE*, vol. 15, no. 10, October 2026. [doi:10.17148/IJARCCE.2026.151070](https://doi.org/10.17148/IJARCCE.2026.151070)

The paper measured an earlier version. There, two of the five scans of App 1 missed flaws because they hit the five-minute limit, and the average found was 81%. The results above were measured later.

## License

MIT
