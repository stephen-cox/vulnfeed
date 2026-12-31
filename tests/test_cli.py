"""Tests for the command line, which is all that the workflow uses."""

import os
import re
import shlex
import shutil
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

from vulnfeed.__main__ import parse_args

ROOT = Path(__file__).parent.parent
WORKFLOW = ROOT / ".github" / "workflows" / "update-feed.yml"
SETTINGS = ("GITHUB_TOKEN", "GITHUB_STEP_SUMMARY", "VULNFEED_WEBHOOK_URL")


def vulnfeed(*args: str, **env: str) -> subprocess.CompletedProcess:
    """Run the real command from the repository, as the workflow does."""
    inherited = {name: value for name, value in os.environ.items() if name not in SETTINGS}
    return subprocess.run(
        [sys.executable, "-m", "vulnfeed", *args],
        cwd=ROOT,
        env=inherited | env,
        capture_output=True,
        text=True,
        timeout=60,
    )


def test_the_workflow_only_uses_commands_that_exist() -> None:
    commands = re.findall(r"run: (python .*vulnfeed.*)", WORKFLOW.read_text())

    assert len(commands) == 3
    for command in commands:
        program, option, module, *args = shlex.split(command)
        assert (program, option, module) == ("python", "-m", "vulnfeed")
        parse_args(args)


def test_the_page_can_be_rebuilt_from_the_published_feed(tmp_path) -> None:
    """With the project's own config, template and feed."""
    shutil.copy(ROOT / "public" / "feed.xml", tmp_path)

    result = vulnfeed("--index-only", "--output", str(tmp_path / "feed.xml"))

    assert result.returncode == 0, result.stderr
    assert 'class="advisory"' in (tmp_path / "index.html").read_text()


@pytest.fixture
def webhook():
    """Accepts anything, and keeps what it was sent."""
    received = []

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802 - name fixed by BaseHTTPRequestHandler
            received.append(self.rfile.read(int(self.headers["Content-Length"])))
            self.send_response(200)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def log_message(self, *args) -> None:
            """Silence per-request logging to stderr."""

    server = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True).start()
    yield f"http://127.0.0.1:{server.server_address[1]}/hook", received
    server.shutdown()
    server.server_close()


def test_the_environment_and_exit_code_are_passed_on(tmp_path, webhook) -> None:
    url, received = webhook
    config, summary = tmp_path / "config.yaml", tmp_path / "summary.md"
    config.write_text("notifications: {format: json}\n")
    command = ("--test-alert", "--config", str(config))

    sent = vulnfeed(*command, VULNFEED_WEBHOOK_URL=url, GITHUB_STEP_SUMMARY=str(summary))
    unset = vulnfeed(*command, GITHUB_STEP_SUMMARY=str(summary))

    assert (sent.returncode, unset.returncode) == (0, 1)
    assert len(received) == 1
    assert "Test alert sent" in summary.read_text()
    assert "VULNFEED_WEBHOOK_URL is not set" in summary.read_text()
