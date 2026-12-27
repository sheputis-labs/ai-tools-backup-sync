import json
import os
from dataclasses import replace

import pytest
from conftest import SECRETS, write

from aisync import cli
from aisync.inventory import collect
from aisync.machine import Machine
from aisync.model import SyncClass


def classes(machine, tool):
    return {" > ".join((i.path, *i.key)): i.cls.value for i in collect(machine)[tool]}


def test_claude_items_on_each_system(machine):
    found = classes(machine, "claude")
    first = "settings.json > hooks > SessionStart > {} > hooks > 0"
    expected = {
        "CLAUDE.md": "sync",
        "AGENTS.md": "sync",
        "statusline.sh": "sync",
        "code.md": "ask",
        "brand-new-thing": "ask",
        "skills/mine": "sync",
        "skills/synced": "never",
        "dev-mods/1/my-mod": "sync",
        "projects/-home-x/memory": "account",
        "projects/-home-x/a.jsonl": "never",
        "plugins/data/some-plugin": "ask",
        "plugins/cache": "never",
        ".credentials.json": "never",
        "hooks/herdr-agent-state.sh": "reinstall",
        first.format(0): "reinstall",
        first.format(1): "sync",
        "settings.json > model": "sync",
        "settings.json > newKey": "ask",
        "settings.json > statusLine": "sync",
        "settings.json > env > EXAMPLE_API_KEY": "ask",
        "settings.json > env > OTEL_EXPORTER_OTLP_ENDPOINT": "account",
        "settings.json > env > DISABLE_AUTOUPDATER": "sync",
        "settings.json > enabledPlugins > a@claude-plugins-official": "sync",
        "settings.json > enabledPlugins > b@acme-tools": "account",
        ".claude.json > oauthAccount": "never",
        ".claude.json > mcpServers > local": "sync",
        ".claude.json > mcpServers > company": "account",
        ".claude.json > mcpServers > remote": "ask",
        ".claude.json > projects > /work/acme > mcpServers > db": "account",
    }
    assert {k: found.get(k) for k in expected} == expected


def test_herdr_items_on_each_system(machine):
    assert classes(machine, "herdr") == {
        "config.toml > new": "ask",
        "config.toml > theme": "sync",
        "config.toml > keys > help": "sync",
        "session.json": "never",
    }
    found = classes(machine, "herdr-app")
    assert found["mods/same"] == "never"
    assert found["mods/changed"] == found["mods/own"] == "sync"
    assert found["layouts/main.json"] == "ask"
    assert found["layouts/own.json"] == "sync"


def test_each_item_occurs_once(machine):
    for items in collect(machine).values():
        places = [(i.path, i.key) for i in items]
        assert len(places) == len(set(places))


@pytest.mark.parametrize("arguments", [["--all"], ["--all", "--json"]])
def test_output_holds_no_value(machine, monkeypatch, capsys, arguments):
    monkeypatch.setattr(Machine, "current", lambda: machine)
    assert cli.main(["inventory", *arguments]) == 0
    output = capsys.readouterr().out
    assert "mcpServers" in output
    assert [s for s in SECRETS if s in output] == []


def test_default_output_leaves_never_items_out(mac, monkeypatch, capsys):
    monkeypatch.setattr(Machine, "current", lambda: mac)
    cli.main(["inventory", "--json"])
    items = [i for tool in json.loads(capsys.readouterr().out).values() for i in tool]
    assert items
    assert not [i for i in items if i["cls"] == SyncClass.NEVER]


def test_missing_tools_are_not_an_error(tmp_path):
    assert set(collect(Machine("linux", tmp_path)).values()) == {None}


def test_moved_folders(mac, tmp_path):
    moved = write(tmp_path / "other/CLAUDE.md", "x").parent
    write(moved / ".claude.json", {"mcpServers": {"a": {"command": "x"}}, "userID": "1"})
    config = write(tmp_path / "herdr.toml", "[theme]\n")
    env = {"CLAUDE_CONFIG_DIR": str(moved), "HERDR_CONFIG_PATH": str(config)}
    changed = replace(mac, env=env)
    assert classes(changed, "claude") == {
        "CLAUDE.md": "sync",
        ".claude.json > mcpServers > a": "sync",
        ".claude.json > userID": "never",
    }
    assert classes(changed, "herdr") == {"config.toml > theme": "sync"}


def test_broken_settings_file_is_reported(mac):
    write(mac.home / ".claude/settings.json", '{"model": }')
    items = [i for i in collect(mac)["claude"] if i.path == "settings.json"]
    assert [(i.cls.value, i.note) for i in items] == [("ask", "invalid JSON at line 1")]


def test_import_outside_the_folder_and_import_loop(mac):
    outside = write(mac.home / "notes/team.md", "@~/.claude/CLAUDE.md\n")
    write(mac.home / ".claude/CLAUDE.md", "@~/notes/team.md\n")
    assert classes(mac, "claude")[outside.as_posix()] == "ask"


def test_symlink_is_stored_as_a_link(mac):
    link = mac.home / ".claude/rules/shared.md"
    link.parent.mkdir()
    try:
        os.symlink("../AGENTS.md", link)
    except OSError:
        pytest.skip("this account cannot create symlinks")
    item = next(i for i in collect(mac)["claude"] if i.path == "rules/shared.md")
    assert item.link_target.replace("\\", "/") == "../AGENTS.md"


def test_unreadable_installed_record_gives_ask(mac):
    write(mac.home / ".config/herdr-app/installed.json", "broken")
    assert classes(mac, "herdr-app")["mods/same"] == "ask"
