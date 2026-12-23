"""How to connect an AI coding assistant to mcp_server.py, and a check that the server answers."""

import base64
import json
import subprocess
import sys
import urllib.parse
from pathlib import Path
from typing import Dict, List, Tuple

SERVER_NAME = "autosecaudit"
_SERVER_FILE = Path(__file__).resolve().parents[1] / "mcp_server.py"


def server_command() -> Tuple[str, List[str]]:
    """The program and arguments that start the MCP server: this Python, so its packages are installed."""
    return sys.executable, [str(_SERVER_FILE)]


def setup_for_clients() -> Dict[str, str]:
    """Install links and settings, in the format each assistant documents."""
    command, args = server_command()
    server = {"command": command, "args": args}
    cursor_config = base64.b64encode(json.dumps(server).encode("utf-8")).decode("ascii")
    vscode_config = json.dumps({"name": SERVER_NAME, **server})
    return {
        "cursor_link": "cursor://anysphere.cursor-deeplink/mcp/install?"
                       + urllib.parse.urlencode({"name": SERVER_NAME, "config": cursor_config}),
        "vscode_link": "vscode:mcp/install?" + urllib.parse.quote(vscode_config, safe=""),
        "claude_code": " ".join(["claude mcp add --scope user", SERVER_NAME, *(f'"{part}"' for part in (command, *args))]),
        "json": json.dumps({"mcpServers": {SERVER_NAME: server}}, indent=2),
    }


def count_server_tools(timeout: float = 30) -> int:
    """Start the MCP server the way an assistant does and return how many tools it offers."""
    command, args = server_command()
    messages = [{"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
                {"jsonrpc": "2.0", "method": "notifications/initialized"},
                {"jsonrpc": "2.0", "id": 2, "method": "tools/list"}]
    done = subprocess.run([command, *args], input="".join(json.dumps(m) + "\n" for m in messages), capture_output=True,
                          text=True, encoding="utf-8", errors="replace", timeout=timeout,
                          creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    replies = {reply.get("id"): reply for reply in map(json.loads, done.stdout.splitlines())}
    return len(replies[2]["result"]["tools"])
