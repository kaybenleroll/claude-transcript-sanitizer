"""The PreToolUse hook that stops slow full-corpus commands being backgrounded.
Payloads only -- no command is ever run."""

import json
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).parent.parent
HOOK = REPO_ROOT / ".claude" / "hooks" / "block-backgrounded-slow-commands.py"


def _run_hook(tool_name: str, tool_input: dict) -> subprocess.CompletedProcess:
    payload = json.dumps({"tool_name": tool_name, "tool_input": tool_input})
    return subprocess.run([sys.executable, str(HOOK)], input=payload, capture_output=True, text=True)


@pytest.mark.parametrize(
    "tool_name,tool_input",
    [
        ("Bash", {"command": "just build-mirror", "run_in_background": True}),
        ("Monitor", {"command": "while true; do sleep 5; done", "description": "wait for redact-check"}),
    ],
)
def test_hook_blocks_backgrounded_slow_command(tool_name, tool_input):
    proc = _run_hook(tool_name, tool_input)
    assert proc.returncode == 2
    assert "[block-backgrounded-slow-commands] Blocked" in proc.stderr


@pytest.mark.parametrize(
    "tool_input",
    [
        {"command": "just build-mirror"},
        {"command": "just test", "run_in_background": True},
    ],
)
def test_hook_allows_foreground_or_quick_command(tool_input):
    proc = _run_hook("Bash", tool_input)
    assert proc.returncode == 0
    assert proc.stderr == ""


def test_hook_is_registered_for_bash_and_monitor():
    settings = json.loads((REPO_ROOT / ".claude" / "settings.json").read_text(encoding="utf-8"))
    (entry,) = settings["hooks"]["PreToolUse"]
    assert entry["matcher"] == "Bash|Monitor"
    assert HOOK.name in entry["hooks"][0]["command"]
