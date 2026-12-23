# Setup

## What you need

- Windows 10 or 11 and Python 3.10 or newer ([python.org](https://www.python.org/downloads/), tick "Add to PATH")
- Docker Desktop, only for OWASP Juice Shop
- Nmap and Nikto are optional. Without them the port and Nikto checks are skipped in a live scan.

## One-click files

Everything is in the `launch` folder. Double-click a file.

| File | What it does | Address |
| :--- | :--- | :--- |
| `1_setup.bat` | Creates `.venv` and installs the packages. Run it once on a new PC. | |
| `2_website.bat` | Starts the website and opens it | http://localhost:5000 |
| `3_testbed_1.bat` | Starts Testbed 1, a deliberately vulnerable app | http://127.0.0.1:8080 |
| `4_testbed_2.bat` | Starts Testbed 2, which has a login form (`admin` / `admin`) | http://127.0.0.1:8081 |
| `5_juice_shop.bat` | Starts OWASP Juice Shop, and Docker Desktop first if needed | http://localhost:3000 |
| `6_demo_shop.bat` | Starts the SQL injection shop from `../demo_site` | http://127.0.0.1:8082 |
| `start_everything.bat` | Starts both testbeds and the website | |
| `stop_everything.bat` | Stops what these files started, and nothing else | |

- **First start:** the website window shows a password for the `admin` account once. Save it.
- **Already running:** starting something twice just opens it again.
- **Juice Shop:** the first start downloads about 800 MB. It runs in its own container, `autosecaudit-juice-shop`, so it does not touch any other Juice Shop you have. Both use port 3000, so only one can run at a time.

The testbeds, the demo shop and Juice Shop are insecure on purpose. They only listen on this computer. Keep it that way.

## First scan

1. Open `start_everything.bat` and sign in as `admin`.
2. Choose **Testbed 1**, keep **Live scan** and **Everything**, and start. It takes one to two minutes.
3. For Testbed 2, open **Sign in to the target** and enter `admin`, `admin` and the login path `/login`.

**Demo** shows sample findings without contacting the target. Its report says so at the top.

## Without the one-click files

Works on Windows, macOS and Linux.

```bash
python tools/launcher.py setup        # once
python tools/launcher.py website      # or testbed-1, testbed-2, juice-shop, demo-shop, all, stop
```

The commands behind them, with `.venv` active:

```bash
python main.py server --real
python main.py testbed --port 8080
python main.py testbed --app2 --port 8081
python main.py scan http://127.0.0.1:8080 --real
```

## Docker Compose

Runs the website and Juice Shop in containers. It needs an admin password:

```bash
AUTOSEC_ADMIN_PASSWORD="choose-a-strong-one" docker compose up -d autosec
docker compose down
```

In PowerShell, set the variable first: `$env:AUTOSEC_ADMIN_PASSWORD = "choose-a-strong-one"`.

## Problems

| What you see | What to do |
| :--- | :--- |
| "Port 5000 is already used by another program" | Another program has the port. Close it, or run `stop_everything.bat` if it is an old window. |
| The admin password is lost | Stop the website, rename `data/users.db`, start again. A new password is shown. Old reports stay, but other accounts must register again. |
| A page stops loading now and then | Chrome sometimes loses connections to this computer, mostly while Docker Desktop runs. Reload the page. A scan that is starting retries by itself. |
| The target is refused | Only this computer and private network addresses can be scanned. |

Settings are listed in the [README](../README.md#%EF%B8%8F-configuration-reference). Reports are saved in `data/reports`.
