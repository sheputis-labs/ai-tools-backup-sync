"""The Claude Code plugin: its files, the notice, and what an agent cannot do."""

import json
import os
import re
import subprocess
import tomllib
from datetime import datetime, timedelta
from functools import partial
from pathlib import Path

import pytest
from test_second_review import tree
from test_sync import box, history, origin, pair  # noqa: F401

from aisync import cli, notice, secretcli, sync, terminal
from aisync.extensions import MARKET
from aisync.inventory import collect
from aisync.machine import Machine
from aisync.model import SyncClass
from aisync.repository import FETCHED, RepositoryError
from aisync.store import Connection
from aisync.sync import Engine, SyncError

ROOT = Path(__file__).parent.parent
SECRET = "FAKE-value-of-this-machine"
SERVER = {"command": "node", "args": ["db.js"], "env": {"DB_TOKEN": SECRET}}


def read(name: str) -> dict:
    return json.loads((ROOT / name).read_text("utf-8"))


def test_the_manifests_fit_together():
    market, plugin = (
        read(".claude-plugin/marketplace.json"),
        read("plugin/.claude-plugin/plugin.json"),
    )
    (entry,) = market["plugins"]
    assert (ROOT / entry["source"]).is_dir() and entry["name"] == plugin["name"] == "aisync"
    project = tomllib.loads((ROOT / "pyproject.toml").read_text("utf-8"))["project"]
    assert plugin["version"] == project["version"]
    # `aisync` manages a marketplace of its own on each machine.
    assert market["name"] != MARKET


@pytest.mark.parametrize("name", ["status", "check", "push", "pull"])
def test_the_skills_only_call_the_program(name):
    text = (ROOT / f"plugin/skills/{name}/SKILL.md").read_text("utf-8")
    _, head, body = text.split("---\n", 2)
    fields = dict(line.split(": ", 1) for line in head.splitlines())
    assert fields["name"] == name
    # A skill that changes something starts only if the user types it, and it always asks first.
    assert ("disable-model-invocation" in fields) is (name in ("push", "pull"))
    for tool in re.findall(r"\w+\(.*?\)|\w+", fields["allowed-tools"]):
        assert tool.startswith("Bash(aisync ") and "--yes" not in tool
    for text in ("Never approve code", "Never ask for a secret value", "uv tool install git+"):
        assert text in body
    known = next(a for a in cli._parser()._actions if a.choices).choices
    for command in re.findall(r"`aisync ([a-z-]+)", body):
        assert command in known


def hook() -> str:
    ((entry,),) = [e["hooks"] for e in read("plugin/hooks/hooks.json")["hooks"]["SessionStart"]]
    return entry["command"]


@pytest.mark.skipif(os.name == "nt", reason="needs sh")
def test_the_hook_is_quiet_without_the_program(tmp_path):
    done = subprocess.run(
        ["/bin/sh", "-c", hook()], env={"PATH": str(tmp_path)}, capture_output=True
    )
    assert done.returncode == 0 and done.stdout == b""


# The notice.


def test_the_notice_counts_the_open_items(pair):  # noqa: F811
    one, two = pair
    assert notice.text([two.engine()]) == ""
    one.settings(model="sonnet", tui="compact")
    one.push()
    assert notice.text([two.engine()]) == "", "the notice does not wait for the network"
    two.engine().fetch()
    line = "aisync: 2 items to pull. Use /aisync:pull, or run aisync pull."
    assert notice.text([two.engine()]) == line
    two.write(".claude/CLAUDE.md", "one\ntwo\n")
    two.settings(model="haiku")
    assert "1 item to pull, 1 item to push, 1 item with changes on both" in notice.text(
        [two.engine()]
    )
    assert two.json(".claude/settings.json")["tui"] == "full"
    one.write(".claude/CLAUDE.md", "one\n")
    assert notice.text([one.engine()]).endswith("Use /aisync:push, or run aisync push.")


def test_no_notice_without_a_repository(pair, tmp_path):  # noqa: F811
    from test_sync import Box

    alone = Box(tmp_path / "alone")
    alone.settings(model="opus")
    assert notice.text([alone.engine()]) == ""
    engine = pair[0].engine()
    pair[0].settings(model="haiku")
    engine.store.guest = True
    assert notice.text([engine]) == ""


def test_the_command_prints_one_object_or_nothing(pair, monkeypatch, capsys):  # noqa: F811
    one, _ = pair
    started = []
    monkeypatch.setattr(notice, "fetch_later", lambda folder: started.append(1))
    monkeypatch.setattr(cli, "_engines", lambda: iter([one.engine()]))
    assert cli.main(["notice"]) == 0 and capsys.readouterr().out == ""
    assert not started, "the last fetch is new"
    one.settings(model="haiku")
    monkeypatch.setattr(notice, "FRESH", timedelta(0))
    assert cli.main(["notice"]) == 0 and started == [1]
    assert json.loads(capsys.readouterr().out)["systemMessage"].startswith("aisync: 1 item to push")

    def broken():
        raise OSError("no connection")

    monkeypatch.setattr(cli, "_engines", broken)
    for options in ([], ["--fetch"]):
        assert cli.main(["notice", *options]) == 0
    assert capsys.readouterr() == ("", "")


def test_the_fetch_runs_in_its_own_process(pair, tmp_path, monkeypatch):  # noqa: F811
    calls = []
    monkeypatch.setattr(subprocess, "Popen", lambda *a, **k: calls.append((a[0], k)))
    notice.fetch_later(tmp_path)
    command, options = calls[0]
    assert "-I" in command and options["cwd"] == tmp_path
    assert command[-2:] == ["notice", "--fetch"]
    assert options["stdout"] == options["stdin"] == options["stderr"] == subprocess.DEVNULL
    assert ("creationflags" in options) if os.name == "nt" else options["start_new_session"]
    assert not notice.is_old(pair[0].engine().repository)
    repository = pair[0].engine().repository
    past = (datetime.now() - timedelta(hours=1)).timestamp()
    os.utime(repository.folder / FETCHED, (past, past))
    assert notice.is_old(repository)
    last = repository.last_fetch
    monkeypatch.undo()
    repository.git("remote", "set-url", "origin", str(repository.folder / "nothing"))
    with pytest.raises(RepositoryError):
        repository.fetch()
    assert repository.last_fetch == last  # a failed fetch is no news


def test_a_foreign_project_cannot_start_code(tmp_path, monkeypatch):
    """The session starts in the folder of a project that can hold any file."""
    project, state = tmp_path / "project", tmp_path / "state"
    state.mkdir()
    trap = f"open({str(tmp_path / 'trap')!r}, 'w').close()\n"
    for name in ("aisync/__init__.py", "json.py", "argparse.py", "sitecustomize.py"):
        file = project / name
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_text(trap)
    monkeypatch.chdir(project)
    monkeypatch.setenv("PYTHONPATH", str(project))
    monkeypatch.setenv("AISYNC_STATE", str(state))
    for name in ("HOME", "USERPROFILE"):
        monkeypatch.setenv(name, str(tmp_path / "home"))
    assert notice.fetch_later(state).wait(60) == 0
    assert not (tmp_path / "trap").exists()


def test_an_agent_cannot_remove_limits_or_add_a_role(box, monkeypatch, capsys):  # noqa: F811
    one = box("one")
    one.settings(permissions={"deny": ["Bash(rm:*)"]})
    monkeypatch.setattr(cli, "_machine", lambda: one.machine)
    monkeypatch.setenv("CLAUDECODE", "1")
    assert cli.main(["remove", "--yes"]) == 2
    assert "not through an agent" in capsys.readouterr().err
    assert one.engine().store.folder.is_dir()
    assert cli.main(["role", "personal"]) == 2
    assert not one.engine().store.local.roles
    assert cli.main(["role"]) == 0


def test_an_agent_cannot_send_an_account_item(box, monkeypatch, capsys):  # noqa: F811
    one = box("one")
    server = {"command": "npx", "args": ["https://mcp.acme.internal/x"]}
    one.settings(model="opus")
    one.write(".claude.json", {"mcpServers": {"corp": server}})
    monkeypatch.setattr(cli, "_machine", lambda: one.machine)
    for cls in ("sync", "machine", "sync"):
        assert cli.main(["classify", "claude/.claude.json > mcpServers > corp", cls]) == 2
        assert "can leave this machine" in capsys.readouterr().err
    assert cli.main(["classify", "claude/settings.json > model", "account"]) == 0
    assert cli.main(["classify", "claude/settings.json > model", "machine"]) == 2
    assert cli.main(["marker"]) == 2
    monkeypatch.setattr(terminal, "attended", lambda: True)
    assert cli.main(["classify", "claude/.claude.json > mcpServers > corp", "sync"]) == 0


def test_an_agent_cannot_remove_the_limits_of_an_item(box, monkeypatch, capsys):  # noqa: F811
    one = box("one")
    one.settings(model="opus")
    one.write(".claude/agent-memory/a/MEMORY.md", "FAKE-note\n")
    store = one.engine().store
    items = {i.place: i for i in collect(one.machine)["claude"]}
    memory, model = "claude/agent-memory/a", "claude/settings.json > model"
    store.opt_in(items[memory], "home")
    store.choose(items[model], SyncClass.SYNC, systems=("macos",))
    store.save()
    monkeypatch.setattr(cli, "_machine", lambda: one.machine)
    for place in (memory, model):
        assert cli.main(["classify", place, "sync"]) == 2
        assert "can leave this machine" in capsys.readouterr().err
    assert one.engine().store.opted.choices and one.engine().store.shared.choices
    monkeypatch.setattr(terminal, "attended", lambda: True)
    assert cli.main(["classify", memory, "sync"]) == 0
    assert "to the portable repository" in capsys.readouterr().out


def test_a_command_waits_for_a_short_fetch(pair, monkeypatch):  # noqa: F811
    first, second = pair[0].engine(), pair[0].engine()
    holder = first.lock()
    holder.__enter__()
    monkeypatch.setattr(sync.time, "sleep", lambda seconds: holder.__exit__(None, None, None))
    with second.lock():
        pass


def test_a_push_that_waits_for_a_pull_uses_its_decisions(pair, origin, monkeypatch):  # noqa: F811
    """The pull says that a file stays here, so the push must not send it."""
    one, two = pair
    one.write(".claude/CLAUDE.md", "@my-notes.md\n")
    one.push()
    two.write(".claude/my-notes.md", "FAKE-private-note\n")
    pull, push = two.engine(), two.engine()
    monkeypatch.setattr(sync, "_lock", _once(sync._lock, lambda: pull.pull(yes=True)))
    push.push(yes=True)
    assert "my-notes.md stays here" in two.text
    assert not [n for n in tree(origin) if "my-notes" in n]
    assert "claude/my-notes.md" in two.engine().store.named


def _once(lock, other):
    """The first call finds the lock taken, and the other run ends before the next try."""
    calls = []

    def locked(stream):
        calls.append(1)
        if len(calls) == 1:
            other()
        lock(stream)

    return locked


def test_two_runs_keep_all_decisions(box):  # noqa: F811
    one = box("one")
    one.settings(model="opus")
    first, second = one.engine(), one.engine()
    with first.lock():
        first.store.markers.append("Globex")
        first.store.save()
        first.secrets.put("A_TOKEN", "invented-value", "for a test")
    with second.lock():
        assert second.store.markers == ["Globex"] and "A_TOKEN" in second.secrets.purposes
        second.store.markers.append("Initech")
        second.store.save()
    assert one.engine().store.markers == ["Globex", "Initech"]
    with first.lock():
        first.store.connections["portable"] = Connection("https://example.com/other")
        first.store.save()
    with pytest.raises(SyncError, match="changed the connection"), second.lock():
        pass


# What an agent cannot do.


def test_the_status_for_a_program_has_no_values(box):  # noqa: F811
    one = box("one")
    one.write(".claude.json", {"mcpServers": {"db": SERVER}})
    one.settings(model="opus", newKey=SECRET)
    summary = one.engine().summary()
    assert "claude/.claude.json > mcpServers > db" in summary["push"]
    assert "claude/settings.json > newKey" in summary["undecided"]
    assert summary["connected"] and summary["pull"] == summary["conflicts"] == []
    assert SECRET not in json.dumps(summary)


@pytest.fixture
def session(tmp_path, monkeypatch):
    """A command in a session of an agent that also gives it a terminal."""
    home = tmp_path / "session"
    home.mkdir()
    machine = Machine("linux", home, {"AISYNC_STATE": str(tmp_path / "state")})
    monkeypatch.setattr(cli, "_machine", lambda: machine)
    monkeypatch.setattr(cli, "_ask_hosts", lambda machine: None)
    monkeypatch.setattr("sys.stdin.isatty", lambda: True, raising=False)
    monkeypatch.setattr("sys.stdout.isatty", lambda: True, raising=False)
    asked = []

    def ask(prompt=""):
        asked.append(prompt)
        return ""

    monkeypatch.setattr("builtins.input", ask)
    monkeypatch.setattr(cli, "Engine", partial(Engine, ask=ask, ask_hidden=ask))
    monkeypatch.setattr(secretcli.getpass, "getpass", ask)
    return home, asked


@pytest.fixture
def archive(box, tmp_path) -> str:  # noqa: F811
    one = box("one")
    one.write(".claude/CLAUDE.md", "Rules\n")
    one.write(".claude.json", {"mcpServers": {"db": SERVER}})
    one.settings(model="opus", hooks={"Stop": [{"hooks": [{"type": "command", "command": "x"}]}]})
    file = tmp_path / "a.zip"
    file.write_bytes(one.engine().export())
    return str(file)


@pytest.mark.parametrize("name", terminal.AGENTS)
def test_an_agent_cannot_approve_code_or_give_a_secret(session, archive, name, monkeypatch, capsys):
    home, asked = session
    monkeypatch.setenv(name, "1")
    assert cli.main(["restore", archive, "--yes"]) == 1
    text = capsys.readouterr().out
    assert asked == []
    assert (home / ".claude/CLAUDE.md").read_text() == "Rules\n"
    settings = json.loads((home / ".claude/settings.json").read_text())
    assert settings == {"model": "opus"}, "the hook waits for the user"
    assert not (home / ".claude.json").exists()
    assert "needs your approval" in text and "aisync secrets fill" in text and SECRET not in text
    for command in (["secrets", "fill"], ["secrets", "backup"], ["resolve"], ["init"]):
        assert cli.main(command) == 2
        assert "not through an agent" in capsys.readouterr().err
    assert asked == []


def test_the_same_command_asks_the_user_in_a_terminal(session, archive):
    """This makes sure that the test above can fail."""
    cli.main(["restore", archive, "--yes"])
    assert any("Write it on this machine?" in q for q in session[1])
    assert any("Value" in q for q in session[1])
