"""Fake home folders. All data is invented."""

import json
from pathlib import Path

import keyring
import pytest
from keyring.backends import fail

from aisync import terminal, visibility
from aisync.herdr import fnv1a
from aisync.machine import Machine

HERDR_HOOK = "#!/bin/sh\n# HERDR_INTEGRATION_ID=claude\n"
SECRETS = [
    "FAKE-oauth-value",
    "FAKE-account-id",
    "FAKE-mcp-value",
    "FAKE-env-value",
    "FAKE-transcript",
    "FAKE-memory",
]


@pytest.fixture(autouse=True)
def no_real_keychain():
    """No test can read or change the keychain of the developer."""
    keyring.set_keyring(fail.Keyring())


@pytest.fixture(autouse=True)
def no_agent(monkeypatch):
    """The tests also run in a session of an agent."""
    for name in terminal.AGENTS:
        monkeypatch.delenv(name, raising=False)


@pytest.fixture(autouse=True)
def no_network(monkeypatch):
    """No test asks a real host if a marketplace is public."""
    monkeypatch.setattr(visibility, "ask_host", lambda url: None)


def write(path: Path, content: str | dict) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(content, indent=2) if isinstance(content, dict) else content
    path.write_text(text, encoding="utf-8", newline="\n")
    return path


@pytest.fixture(params=["macos", "linux", "wsl", "windows"])
def machine(request, tmp_path) -> Machine:
    return build(tmp_path / "home folder", request.param)


@pytest.fixture
def mac(tmp_path) -> Machine:
    return build(tmp_path / "home", "macos")


def build(home: Path, os_name: str) -> Machine:
    machine = Machine(os_name, home, {})
    claude = home / ".claude"
    hook = write(claude / "hooks/herdr-agent-state.sh", HERDR_HOOK)
    status = write(claude / "statusline.sh", "#!/bin/bash\n")
    # Only a Windows home has backslashes, also when the tests for the others run on Windows.
    status_path, hook_path = (
        str(p) if os_name == "windows" else p.as_posix() for p in (status, hook)
    )
    write(claude / "CLAUDE.md", "@~/.claude/AGENTS.md\nMail @nobody. `@~/.claude/code.md`\n")
    write(claude / "AGENTS.md", "Rules\n")
    write(claude / "code.md", "not imported\n")
    write(claude / ".credentials.json", {"token": "FAKE-oauth-value"})
    write(claude / "history.jsonl", "FAKE-transcript")
    write(claude / "projects/-home-x/memory/MEMORY.md", "FAKE-memory")
    write(claude / "projects/-home-x/a.jsonl", "FAKE-transcript")
    write(claude / "skills/mine/SKILL.md", "skill\n")
    write(claude / "skills/synced/theirs/SKILL.md", "skill\n")
    write(claude / "dev-mods/1/my-mod/.claude-plugin/plugin.json", {"name": "my-mod"})
    write(claude / "brand-new-thing/file", "x")
    write(claude / "plugins/data/some-plugin/state.json", "{}")
    write(claude / "plugins/cache/x", "x")
    write(
        claude / "settings.json",
        {
            "model": "opus",
            "newKey": 1,
            "env": {
                "EXAMPLE_API_KEY": "FAKE-env-value",
                "OTEL_EXPORTER_OTLP_ENDPOINT": "http://127.0.0.1:4318",
                "DISABLE_AUTOUPDATER": "1",
            },
            "hooks": {
                "SessionStart": [
                    {"hooks": [{"type": "command", "command": f"bash '{hook_path}' session"}]},
                    {"hooks": [{"type": "command", "command": "echo hello"}]},
                ]
            },
            "statusLine": {"type": "command", "command": f'bash "{status_path}"'},
            "enabledPlugins": {"a@claude-plugins-official": True, "b@acme-tools": False},
        },
    )
    write(
        home / ".claude.json",
        {
            "oauthAccount": {"id": "FAKE-account-id"},
            "mcpServers": {
                "local": {"command": "npx", "env": {"API_TOKEN": "FAKE-mcp-value"}},
                "company": {"url": "https://mcp.acme.internal/x"},
                "remote": {"url": "https://mcp.example.com/x"},
            },
            "projects": {"/work/acme": {"mcpServers": {"db": {}}, "history": ["FAKE-transcript"]}},
        },
    )
    herdr = home / ("AppData/Roaming/herdr" if os_name == "windows" else ".config/herdr")
    write(herdr / "config.toml", '# note\nnew = 1\n[theme]\nname = "nord"\n[keys]\nhelp = "f1"\n')
    write(herdr / "session.json", {"cwd": "FAKE-transcript"})
    app = home / ".config/herdr-app"
    write(app / "keys.json", {"global": {}})
    for mod in ("same", "changed", "own"):
        write(app / f"mods/{mod}/main.js", "code\n")
    write(app / "mods/same/jsconfig.json", "generated")
    write(app / "layouts/main.json", "{}")
    write(app / "layouts/own.json", "{}")
    code = fnv1a(b"code\n")
    shipped = {"same": {"main.js": code}, "changed": {"main.js": "0" * 16}, "layout:main": {}}
    write(app / "installed.json", shipped)
    return machine
