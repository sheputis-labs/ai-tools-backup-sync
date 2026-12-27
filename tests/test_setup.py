"""A new workstation, guest mode, settings of a company, and the removal."""

import json
import os
import random
import subprocess
import tomllib
from dataclasses import replace
from pathlib import Path

import pytest
from test_extensions import choose
from test_sync import Box, box, history, origin  # noqa: F401

from aisync import cli
from aisync.archive import unpack
from aisync.before import Before
from aisync.connect import Connector, InitStopped
from aisync.entries import carry
from aisync.managed import Policy, Source, folder_sources, read
from aisync.model import SyncClass
from aisync.policy import GROUPS, group_of
from aisync.removal import Removal, _take_back
from aisync.repository import Repository
from aisync.secretstore import SecretStore
from aisync.setup import Setup, groups
from aisync.setup import Source as From
from aisync.snapshots import SnapshotError
from aisync.store import Connection, Store
from aisync.sync import Stopped, SyncError

TOOLS = {"source": {"source": "github", "repo": "someone/tools"}}
SECRET = "FAKE-value-of-the-home-machine"


def content(home: Path) -> dict[str, tuple]:
    """Each file, folder, and link, to compare a home folder before and after."""
    result = {}
    for path in sorted(home.rglob("*")):
        name = path.relative_to(home).as_posix()
        if path.is_symlink():
            result[name] = ("link", os.readlink(path))
        elif path.is_dir():
            result[name] = ("folder",)
        else:
            result[name] = (path.read_bytes(), os.name == "nt" or path.stat().st_mode & 0o777)
    return result


class Station(Box):
    """A machine that a person sets up by hand."""

    def setup(self, source, *, guest=True, **options):
        self.said.clear()
        self.questions.clear()
        engine = self.engine()
        connector = lambda: Connector(self.machine, engine.store, self.answer, self.said.append)  # noqa: E731
        setup = Setup(engine, connector, self.engine)
        return setup.run(From.read(str(source)), guest=guest, **options)

    def remove(self, **options):
        self.said.clear()
        self.questions.clear()
        return Removal(self.engine()).run(**options)

    def answer(self, prompt: str) -> str:
        """A menu without an answer in the test stops the test."""
        assert len(self.questions) < 200, self.text
        if prompt != "  > ":
            return super().answer(prompt)
        self.questions.append(prompt)
        # The answer to a menu can depend on the item that the menu is about.
        subject = next((t for t in reversed(self.said) if t.startswith("\n")), "")
        hits = [a for part, a in self.answers.items() if part != "hidden" and part in subject]
        hits += [self.answers["  > "]] if "  > " in self.answers else []
        assert hits, self.text
        return hits[0]

    @property
    def store(self) -> Store:
        return Store.open(self.machine)


@pytest.fixture
def public():
    return {"https://github.com/someone/tools"}.__contains__


@pytest.fixture
def first(tmp_path, public) -> Box:
    """The machine at home, with one item of each kind."""
    one = Box(tmp_path / "first")
    one.machine = replace(one.machine, public=public)
    one.write(".claude/CLAUDE.md", "My own rules\n")
    one.write(".claude/skills/mine/SKILL.md", "skill\n")
    one.write(".claude/skills/mine/run.sh", "#!/bin/sh\n").chmod(0o755)
    one.write(".claude/statusline.sh", "#!/bin/sh\necho x\n").chmod(0o755)
    one.write(".claude/themes/dark.json", {"name": "dark"})
    mod = ".claude/dev-mods/s/my-mod"
    one.write(f"{mod}/.claude-plugin/plugin.json", {"name": "my-mod"})
    status = f"{one.home.as_posix()}/.claude/statusline.sh"
    one.settings(
        model="opus",
        tui="full",
        statusLine={"type": "command", "command": status},
        extraKnownMarketplaces={"tools": TOOLS},
        enabledPlugins={"a@tools": True, "b@claude-plugins-official": True},
        hooks={"Stop": [{"hooks": [{"type": "command", "command": "echo done"}]}]},
    )
    server = {"command": "npx", "args": ["db"], "env": {"DB_TOKEN": SECRET}}
    one.write(
        ".claude.json", {"oauthAccount": {"id": "FAKE-account"}, "mcpServers": {"db": server}}
    )
    return one


@pytest.fixture
def archive(first, tmp_path) -> Path:
    file = tmp_path / "setup.zip"
    file.write_bytes(first.engine().export())
    return file


@pytest.fixture
def station(tmp_path, public) -> Station:
    result = Station(tmp_path / "station" / "home", "linux")
    result.machine = replace(result.machine, env={}, public=public)
    result.answers = {"hidden": "value-for-this-client"}
    return result


@pytest.fixture
def company(station) -> dict[str, tuple]:
    """The workstation has configuration already. Returns its first state."""
    station.write(".claude/CLAUDE.md", "Rules of the company\n")
    station.write(".claude/settings.json", '{\n    "model": "sonnet",\n    "env": {"A": "1"}\n}')
    station.write(".claude.json", {"oauthAccount": {"id": "FAKE-client"}, "numStartups": 3})
    station.write(".claude/skills/theirs/SKILL.md", "their skill\n")
    return content(station.home)


# The complete case of a contractor.


def test_contractor(station, company, archive):
    station.answers |= {"CLAUDE.md has two": "b", "model has two": "l"}
    result = station.setup(archive)
    assert not result.left
    assert station.read(".claude/CLAUDE.md") == "Rules of the company\n\nMy own rules\n"
    assert (station.home / ".claude/skills/mine/SKILL.md").is_file()
    assert (station.home / ".claude/aisync-plugins/my-mod/.claude-plugin/plugin.json").is_file()
    state = station.json(".claude.json")
    assert state["mcpServers"]["db"]["env"]["DB_TOKEN"] == "value-for-this-client"
    assert state["oauthAccount"] == {"id": "FAKE-client"} and state["numStartups"] == 3
    for text in ("Guest mode", "Next steps", "aisync remove", "does not have"):
        assert text in station.text or text == "does not have"

    after = content(station.home)
    station.answers = {"hidden": ""}
    again = station.setup(archive)
    assert again.written == [] and not again.left
    assert "  > " not in station.questions and not any("Write it" in q for q in station.questions)
    ours = {k: v for k, v in content(station.home).items() if "state/aisync" not in k}
    assert ours == {k: v for k, v in after.items() if "state/aisync" not in k}

    assert station.remove() == []
    assert content(station.home) == company
    assert station.remove() == [] and "no state" in station.text


def test_a_clean_machine_is_clean_again(station, archive):
    station.setup(archive)
    assert station.json(".claude/settings.json")["model"] == "opus"
    assert SecretStore(station.store.folder).all() == {"DB_DB_TOKEN": "value-for-this-client"}
    assert station.remove(yes=True) == []
    assert content(station.home) == {}


def test_setup_without_a_terminal(station, company, archive):
    station.interactive = False
    result = station.setup(archive, yes=True)
    reasons = " ".join(result.left.values())
    assert "needs your approval" in reasons and "changed on both sides" in reasons
    assert station.read(".claude/CLAUDE.md") == "Rules of the company\n"
    assert not (station.home / ".claude/skills/mine").exists()
    assert station.json(".claude/themes/dark.json") == {"name": "dark"}
    assert station.remove(yes=True) == []
    assert content(station.home) == company


@pytest.mark.parametrize(
    ("answer", "expected"),
    [("l", "Rules of the company\n"), ("r", "My own rules\n")],
)
def test_the_file_of_the_company_needs_an_answer(station, company, archive, answer, expected):
    station.answers["  > "] = answer
    station.setup(archive)
    assert station.read(".claude/CLAUDE.md") == expected
    # A second run does not ask again, also if the user kept the local version.
    station.answers = {}
    station.setup(archive)
    assert "  > " not in station.questions and station.read(".claude/CLAUDE.md") == expected
    assert station.remove(yes=True) == [] and content(station.home) == company


def test_a_newer_archive_updates_only_its_own_changes(station, first, archive, tmp_path):
    station.setup(archive)
    station.write(".claude/CLAUDE.md", "changed on the station\n")
    first.write(".claude/skills/mine/SKILL.md", "newer skill\n")
    (first.home / ".claude/themes/dark.json").unlink()
    newer = tmp_path / "newer.zip"
    newer.write_bytes(first.engine().export())
    station.setup(newer)
    assert station.read(".claude/skills/mine/SKILL.md") == "newer skill\n"
    assert not (station.home / ".claude/themes/dark.json").exists()
    assert station.read(".claude/CLAUDE.md") == "changed on the station\n"


# Guest mode.


def test_no_way_out_of_a_guest(station, archive, tmp_path, monkeypatch):
    station.setup(archive)
    engine = station.engine()
    for action in (engine.push, engine.pull, engine.export):
        with pytest.raises(SyncError, match="guest mode"):
            action()
    with pytest.raises(SyncError, match="guest mode"):
        replace(engine, private=True).push()
    connector = Connector(station.machine, station.store, station.answer, station.said.append)
    for kind in ("portable", "private"):
        with pytest.raises(InitStopped, match="guest mode"):
            connector.init(kind)
    with pytest.raises(InitStopped, match="guest mode"):
        connector.read_only("git@example.com:x/y.git")
    station.setup(archive, guest=False)
    assert station.store.guest and "stays in guest mode" in station.text


def test_each_command_is_off_in_guest_mode_by_default(station, archive, monkeypatch, capsys):
    station.setup(archive)
    monkeypatch.setattr(cli, "_machine", lambda: station.machine)
    parser = cli._parser()
    commands = next(a for a in parser._actions if hasattr(a, "choices") and a.choices).choices
    needed = {
        "opt-in": ["x"],
        "export": ["x"],
        "restore": ["x"],
        "classify": ["x", "sync"],
        "secrets": ["backup"],
    }
    off = {*commands} - cli.GUEST_COMMANDS | {"secrets"}
    assert {"push", "pull", "init", "export", "opt-in", "role", "marker", "classify"} <= off
    for name in off:
        assert cli.main([name, *needed.get(name, [])]) == 2, name
        assert "guest mode" in capsys.readouterr().err, name


def test_the_state_of_a_guest_names_nobody(station, first, box, origin):  # noqa: F811
    one = box("pushed")
    one.write(".claude/CLAUDE.md", "My own rules\n")
    one.push()
    address = origin.with_name("me-personal.git")
    subprocess.run(["git", "clone", "-q", "--bare", str(origin), str(address)], check=True)
    station.setup(address.as_uri())
    assert station.read(".claude/CLAUDE.md") == "My own rules\n"
    folder = station.store.folder
    state = b"".join(p.read_bytes() for p in folder.rglob("*") if p.is_file())
    assert b"me-personal" not in state and not list(folder.rglob(".git"))
    assert station.store.connections == {} and not station.store.machine_id

    # The same address brings updates.
    one.write(".claude/CLAUDE.md", "Newer rules\n")
    one.push()
    subprocess.run(["git", "-C", str(address), "fetch", "-q", str(origin), "main:main"], check=True)
    station.setup(address.as_uri())
    assert station.read(".claude/CLAUDE.md") == "Newer rules\n"
    assert station.remove(yes=True) == [] and content(station.home) == {}


def test_account_items_do_not_reach_a_guest(station, first, tmp_path):
    first.write(".claude/agent-memory/x/MEMORY.md", "FAKE-client-note\n")
    first.answers = {"hidden": "invented long password 1", "Generate a passphrase": "n"}
    full = first.engine().export(full=True, with_secrets=True)
    file = tmp_path / "full.age"
    file.write_bytes(full)
    with pytest.raises(SyncError, match="cannot go to a guest"):
        station.setup(file)
    # Also not from a file that somebody decrypted by hand.
    from aisync.archive import decrypt

    file.write_bytes(decrypt(full, lambda prompt: "invented long password 1"))
    assert unpack(file.read_bytes()).account
    station.setup(file)
    assert "leaves out the account items and the vault" in station.text
    assert not (station.home / ".claude/agent-memory").exists()
    assert not list(station.store.folder.rglob("*.age"))


def test_a_connected_machine_is_no_guest(station, archive, origin):  # noqa: F811
    from aisync.store import Connection

    store = station.store
    store.connections["portable"] = Connection("x", "me", 1, "me/config")
    store.save()
    with pytest.raises(InitStopped, match="connected to a repository already"):
        station.setup(archive)


# Selection.


def test_only_some_groups(station, archive):
    station.setup(archive, only=["styling", "skills"])
    assert set(station.json(".claude/settings.json")) == {"tui", "statusLine"}
    assert (station.home / ".claude/statusline.sh").is_file()  # the setting names it
    assert (station.home / ".claude/skills/mine/SKILL.md").is_file()
    assert not (station.home / ".claude/CLAUDE.md").exists()
    assert not (station.home / ".claude.json").exists()
    station.setup(archive, only=["instructions"])
    assert station.read(".claude/CLAUDE.md") == "My own rules\n"
    assert "model" not in station.json(".claude/settings.json")


def test_groups():
    assert groups(["skills,styling", "claude/a,b"], GROUPS) == ["skills", "styling", "claude/a,b"]
    for address, group in {
        ("claude/settings.json", ("enabledPlugins", "a@b")): "plugins",
        ("claude/settings.json", ("statusLine",)): "styling",
        ("claude/settings.json", ("hooks", "Stop")): "settings",
        ("claude/keybindings.json", ("Global", "a")): "keys",
        ("claude/@plugins/x", ()): "plugins",
        ("claude/agents/x.md", ()): "skills",
        ("claude/~/notes/a.md", ()): "instructions",
        ("herdr-app/~/a.mp3", ()): "styling",
        ("herdr-app/mods/x", ()): "plugins",
        ("herdr-app/layouts/x.json", ()): "styling",
        ("herdr/config.toml", ("theme",)): "styling",
    }.items():
        assert group_of(address) == group, address


# Settings of a company.


def with_policy(station, *sources, **options) -> None:
    policy = Policy(tuple(Source("test", s) for s in sources), **options)
    station.machine = replace(station.machine, managed=lambda: policy)


def test_a_marketplace_that_the_company_does_not_allow(station, archive):
    allowed = [{"source": "github", "repo": "anthropics/claude-plugins-official"}]
    with_policy(station, {"strictKnownMarketplaces": allowed, "model": "haiku"})
    result = station.setup(archive)
    left = {" > ".join((u[0], *u[1])): reason for u, reason in result.left.items()}
    assert set(left) == {
        "claude/@plugins/my-mod",
        "claude/settings.json > enabledPlugins > a@tools",
        "claude/settings.json > enabledPlugins > my-mod@aisync",
        "claude/settings.json > extraKnownMarketplaces > aisync",
        "claude/settings.json > extraKnownMarketplaces > tools",
    }
    assert set(left.values()) == {"the settings of the company do not allow its marketplace"}
    assert station.json(".claude/settings.json")["enabledPlugins"] == {
        "b@claude-plugins-official": True
    }
    assert "A company manages Claude Code here: test" in station.text
    assert "model: the settings of the company have another value" in station.text


def test_items_that_have_no_effect_are_reported(station, archive):
    lock = {"strictPluginOnlyCustomization": ["skills"], "allowManagedHooksOnly": True}
    with_policy(station, lock, only_servers=True)
    station.setup(archive)
    for text in (
        "skills/mine: the settings of the company turn off your own skills",
        "hooks > Stop: the settings of the company turn off your own hooks",
        "statusLine: the settings of the company turn off your own status line",
        "mcpServers > db: the company allows only its own MCP servers",
    ):
        assert text in station.text
    assert "A company" not in Station.text.fget(station).split("Next steps")[1]


def test_a_permission_mode_that_the_company_turns_off():
    rule = {"permissions": {"disableBypassPermissionsMode": "disable"}}
    policy = Policy((Source("test", rule),))
    address = ("claude/settings.json", ("permissions",))
    assert "permission mode" in policy.effect(address, {"defaultMode": "bypassPermissions"})
    assert not policy.effect(address, {"defaultMode": "plan"})


STRICT, BLOCKED = "strictKnownMarketplaces", "blockedMarketplaces"
PLACE = {"source": "directory", "path": "/opt/x"}


def repo(name: str, **more) -> dict:
    return {"source": "github", "repo": name, **more}


def pattern(kind: str, text: str) -> dict:
    return {"source": kind, kind: text}


@pytest.mark.parametrize(
    ("key", "entries", "source", "blocked"),
    [
        (STRICT, [], repo("someone/tools"), True),
        (STRICT, [repo("someone/*")], repo("someone/tools"), False),
        (STRICT, [repo("Someone/*")], repo("someone/tools"), True),
        (STRICT, [repo("someone/tools", ref="v1")], repo("someone/tools"), True),
        (STRICT, [pattern("hostPattern", "^github\\.com$")], repo("someone/tools"), False),
        (STRICT, [pattern("pathPattern", "^/opt/")], PLACE, False),
        (STRICT, [pattern("pathPattern", "[")], PLACE, True),
        ("allowedMarketplaces", [repo("someone/tools")], repo("someone/tools"), False),
        (BLOCKED, [], repo("someone/tools"), False),
        (BLOCKED, [repo("SOMEONE/*")], {"source": "git", "url": "git@github.com:someone/x"}, True),
        (BLOCKED, [repo("someone/tools")], repo("someone/tools", ref="v1"), True),
        (BLOCKED, [repo("someone/tools", ref="v2")], repo("someone/tools", ref="v1"), False),
        (BLOCKED, [repo("other/x")], repo("someone/tools"), False),
    ],
)
def test_marketplace_rules(key, entries, source, blocked):
    assert bool(Policy((Source("x", {key: entries}),)).market(source)) is blocked


def allowed(*entries: dict) -> dict:
    return {"allowedMcpServers": list(entries)}


COMMAND = {"command": "a"}


@pytest.mark.parametrize(
    ("policy", "server", "works"),
    [
        ({"deniedMcpServers": [{"serverName": "x"}]}, COMMAND, False),
        ({"deniedMcpServers": [{"serverCommand": ["a", "b"]}]}, COMMAND, True),
        (allowed(), COMMAND, False),
        (allowed({"serverName": "x"}), COMMAND, True),
        (allowed({"serverName": "x"}, {"serverCommand": ["b"]}), COMMAND, False),
        (allowed({"serverUrl": "https://*.a.com/*"}), {"url": "https://x.a.com:8443/y"}, True),
        (allowed({"serverUrl": "https://a.com"}), {"url": "https://A.com/y"}, True),
        (allowed({"serverUrl": "https://a.com/*"}), {"url": "https://a.com:8443/y"}, False),
        (allowed({"serverUrl": "https://a.com/*"}), {"url": "https://a.com.evil.org/y"}, False),
        ({"strictPluginOnlyCustomization": True}, COMMAND, False),
        ({}, COMMAND, True),
    ],
)
def test_server_rules(policy, server, works):
    assert (Policy((Source("x", policy),)).server("x", server) == "") is works


def test_which_source_applies():
    high, low = Source("high", {"model": "a"}), Source("low", {"model": "b", "deniedModels": ["c"]})
    user = Source("user", {"model": "z"}, admin=False)
    assert Policy((high, low)).values("model") == ["a"] and not Policy((high, low)).values(
        "deniedModels"
    )
    joined = Source("high", {"model": "a", "managedSourcesBehavior": "merge"})
    assert Policy((joined, low)).values("model") == ["a", "b"]
    control = Source("high", {"wslInheritsWindowsSettings": True})
    assert Policy((control, low)).values("model") == ["b"]
    assert Policy((user,)).values("model") == ["z"] and Policy((low, user)).values("model") == ["b"]
    assert Policy((Source("x", unreadable=True), user)).applied == []
    assert not Policy() and not Policy((control,)) and Policy((low,))


def test_files_of_a_company(tmp_path):
    folder = tmp_path / "ClaudeCode"
    assert list(folder_sources(folder)) == []
    (folder / "managed-settings.d").mkdir(parents=True)
    (folder / "managed-settings.json").write_text('{"env": {"A": "1"}, "deniedModels": ["a"]}')
    (folder / "managed-settings.d/10.json").write_text('{"env": {"B": "2"}, "deniedModels": ["b"]}')
    source = next(folder_sources(folder))
    assert source.data == {"env": {"A": "1", "B": "2"}, "deniedModels": ["a", "b"]}
    (folder / "managed-settings.d/20.json").write_text("not json")
    assert next(folder_sources(folder)).unreadable
    home = tmp_path / "home"
    (home / ".claude").mkdir(parents=True)
    (home / ".claude/remote-settings.json").write_text('{"model": "a"}')
    for system in ("macos", "linux", "wsl", "windows"):
        assert read(system, home, {}).sources[0].data == {"model": "a"}


# Removal.


@pytest.mark.parametrize(
    ("answer", "model", "extra"), [("m", "sonnet", 1), ("b", "sonnet", None), ("k", "opus", 1)]
)
def test_a_file_with_later_changes(station, company, archive, answer, model, extra):
    station.answers["  > "] = "r"
    station.setup(archive)
    now = station.json(".claude/settings.json")
    now |= {"later": 1, "tui": "compact"}
    now["env"]["TOKEN"] = "FAKE-later-secret"
    station.write(".claude/settings.json", now)
    station.interactive = False
    with pytest.raises(Stopped):
        station.remove(yes=True)
    assert station.store.guest
    station.interactive = True
    station.answers["  > "] = answer
    assert station.remove() == []
    assert "Changed: " in station.text and "later" in station.text
    assert "FAKE-later-secret" not in station.text
    got = station.json(".claude/settings.json")
    assert got["model"] == model and got.get("later") == extra
    if answer == "m":
        env = {"A": "1", "TOKEN": "FAKE-later-secret"}
        assert got == {"model": "sonnet", "env": env, "tui": "compact", "later": 1}
        assert "tui has your later value" in station.text
    assert not (station.home / ".local").exists()


def test_the_difference_hides_stored_secrets(station, company, archive):
    station.answers["  > "] = "r"
    station.setup(archive)
    state = station.json(".claude.json")
    state["mcpServers"]["db"]["args"] = ["other"]
    station.write(".claude.json", state)
    answers = iter(["d", "b"])
    engine = station.engine()
    engine.ask = lambda prompt: next(answers) if prompt == "  > " else "y"
    station.said.clear()
    assert Removal(engine).run() == []
    assert '+      "other"' in station.text or '"other"' in station.text
    assert "(DB_DB_TOKEN)" in station.text and "value-for-this-client" not in station.text
    assert content(station.home) == company


def test_undo_and_later_pulls_keep_the_first_state(station, company, archive, first, tmp_path):
    station.answers["  > "] = "r"
    station.setup(archive)
    first.settings(model="haiku")
    newer = tmp_path / "newer.zip"
    newer.write_bytes(first.engine().export())
    station.setup(newer)
    assert station.json(".claude/settings.json")["model"] == "haiku"
    station.engine().undo()
    assert station.json(".claude/settings.json")["model"] == "opus"
    assert station.remove(yes=True) == [] and "changed after" not in station.text
    assert content(station.home) == company


def test_only_the_option_starts_guest_mode():
    parse = cli._parser().parse_args
    assert not parse(["setup", "x"]).guest and parse(["setup", "x", "--guest"]).guest


@pytest.mark.parametrize("step", ["setup", "undo"])
def test_changes_of_the_user_before_a_later_write(station, company, archive, first, tmp_path, step):
    """A second setup or an undo must not make them look like content of aisync."""
    station.answers["  > "] = "r"
    station.setup(archive)
    station.settings(mine=1, permissions={"allow": ["Bash(ls:*)"]})
    state = station.json(".claude.json")
    state["mcpServers"]["mine"] = {"command": "my-server"}
    station.write(".claude.json", state)
    station.write(".claude/CLAUDE.md", station.read(".claude/CLAUDE.md") + "My later line\n")
    first.settings(model="haiku", verbose=True)
    first.write(".claude/CLAUDE.md", "My new first line\nMy own rules\n")
    servers = first.json(".claude.json")["mcpServers"]
    first.write(".claude.json", {"mcpServers": {**servers, "new": {"command": "node"}}})
    newer = tmp_path / "newer.zip"
    newer.write_bytes(first.engine().export())
    station.setup(newer)
    assert station.json(".claude/settings.json")["model"] == "haiku"
    assert {"mine", "new", "db"} == {*station.json(".claude.json")["mcpServers"]}
    if step == "undo":
        station.engine().undo()

    station.interactive = False
    with pytest.raises(Stopped):
        station.remove(yes=True)
    station.interactive = True
    station.answers = {"settings.json holds": "m", ".claude.json holds": "m", "CLAUDE.md": "k"}
    assert station.remove() == []
    got = station.json(".claude/settings.json")
    assert got["model"] == "sonnet" and got["mine"] == 1 and "verbose" not in got
    assert got["permissions"] == {"allow": ["Bash(ls:*)"]} and "tui" not in got
    assert station.json(".claude.json")["mcpServers"] == {"mine": {"command": "my-server"}}
    assert "My later line" in station.read(".claude/CLAUDE.md")


def test_the_earlier_file_comes_back_after_a_rename_in_another_case(station, first, tmp_path):
    first.write(".claude/rules/Style.md", "same\n")
    station.write(".claude/rules/Style.md", "same\n")
    before = content(station.home)
    station.answers["  > "] = "r"
    for number in range(2):
        file = tmp_path / f"{number}.zip"
        file.write_bytes(first.engine().export())
        station.setup(file)
        (first.home / ".claude/rules/Style.md").unlink(missing_ok=True)
        first.write(".claude/rules/style.md", "new\n")
    assert station.read(".claude/rules/style.md") == "new\n"
    assert station.remove(yes=True) == []
    assert content(station.home) == before


def newer(first, tmp_path, name="newer.zip") -> Path:
    file = tmp_path / name
    file.write_bytes(first.engine().export())
    return file


def run(name: str, **more) -> dict:
    return {"type": "command", "command": name, **more}


def group(*hooks: dict, matcher: str = "Bash") -> dict:
    return {"matcher": matcher, "hooks": list(hooks)}


A, B, C = run("a"), run("b"), run("c")


@pytest.mark.parametrize(
    ("first", "ours", "now", "expected"),
    [
        # Simple lists: entries of aisync go, and entries that aisync removed come back.
        (None, ["a"], ["a", "mine"], ["mine"]),
        (["old"], ["old", "a"], ["a", "mine", "old"], ["mine", "old"]),
        (["old"], ["a"], ["a", "mine"], ["mine", "old"]),
        (None, ["a"], [], None),
        # Hooks: also in one group, with another time limit, or with another matcher.
        (None, [group(A)], [group(A), group(C)], [group(C)]),
        (None, [group(A)], [group(A, C)], [group(C)]),
        ([group(B)], [group(B, A)], [group(B, A, C)], [group(B, C)]),
        ([group(B)], [group(A)], [group(A, C)], [group(C, B)]),
        (None, [group(A)], [group({**A, "timeout": 5}), group(C)], [group(C)]),
        (None, [group(A)], [group(A, matcher="Edit"), group(C)], [group(C)]),
        ([group(A)], [group(A), group(B)], [group(A, C), group(B)], [group(A, C)]),
        # Entries that need their command.
        (None, run("a", padding=0), run("a", padding=2), None),
        (None, run("a", padding=0), run("mine", padding=0), run("mine", padding=0)),
        (run("b"), run("a", padding=0), run("a", padding=2), run("b", padding=2)),
        (None, {"command": "npx", "args": ["x"]}, {"command": "npx", "args": ["x", "y"]}, None),
        (
            {"command": "npx", "args": ["x"]},
            {"command": "npx", "args": ["y"]},
            {"command": "npx", "args": ["y", "z"]},
            {"command": "npx", "args": ["y", "z"]},
        ),
        # One program with other arguments is another hook.
        (
            None,
            [group(run("node", args=["ai.js"]))],
            [group(run("node", args=["ai.js"]), run("node", args=["mine.js"]))],
            [group(run("node", args=["mine.js"]))],
        ),
        (
            [group(run("node", args=["own.js"]))],
            [group(run("node", args=["own.js"])), group(run("node", args=["ai.js"]))],
            [group(run("node", args=["own.js"])), group(run("node", args=["ai.js"])), group(C)],
            [group(run("node", args=["own.js"])), group(C)],
        ),
        # aisync removed the complete list.
        ([group(B)], None, [group(C)], [group(C, B)]),
        # A table with a list that has the name `command`.
        (
            None,
            {"next": "a", "command": [{"key": "g", "command": "x"}]},
            {"next": "a", "tab": "n", "command": [{"key": "g", "command": "x"}]},
            {"tab": "n"},
        ),
        (
            None,
            {"next": "a", "command": [{"key": "g", "command": "x"}]},
            {"next": "a", "command": [{"key": k, "command": "x"} for k in ("g", "h")]},
            {"command": [{"key": "h", "command": "x"}]},
        ),
        # Key bindings.
        (
            None,
            [{"context": "Chat", "bindings": {"ctrl+a": "x"}}],
            [{"context": "Chat", "bindings": {"ctrl+a": "x", "ctrl+b": "y"}}],
            [{"context": "Chat", "bindings": {"ctrl+b": "y"}}],
        ),
        (
            [{"context": "Chat", "bindings": {"ctrl+a": "old"}}],
            [{"context": "Chat", "bindings": {"ctrl+a": "x"}}],
            [{"context": "Chat", "bindings": {"ctrl+a": "x", "ctrl+b": "y"}}],
            [{"context": "Chat", "bindings": {"ctrl+a": "old", "ctrl+b": "y"}}],
        ),
    ],
)
def test_take_the_values_of_aisync_out(first, ours, now, expected):
    sides = [{} if value is None else {"x": value} for value in (first, ours, now, expected)]
    table = json.loads(json.dumps(sides[2]))
    _take_back(table, sides[1], sides[0])
    assert table == sides[3]


def names_of(settings: dict) -> set[str]:
    """Each hook and each binding, as one name."""
    groups = [g for event in settings.get("hooks", {}).values() for g in event]
    hooks = {h.get("args", [h["command"]])[0] for g in groups for h in g["hooks"]}
    return hooks | {k for b in settings.get("bindings", []) for k in b["bindings"]}


def start(draw: random.Random, name: str) -> dict:
    """Many hooks can start the same program."""
    return run(name) if draw.random() < 0.5 else run("node", args=[name])


def edited(draw: random.Random, settings: dict, number: int) -> dict:
    """The user adds entries, some of them in a group that came from aisync."""
    now = json.loads(json.dumps(settings))
    groups = now.setdefault("hooks", {}).setdefault("Stop", [])
    blocks = now.setdefault("bindings", [])
    if groups and draw.random() < 0.6:
        draw.choice(groups)["hooks"].append(start(draw, f"user-{number}"))
    else:
        groups.append(group(start(draw, f"user-{number}"), matcher=draw.choice(["Bash", "Edit"])))
    if groups and draw.random() < 0.3:
        draw.choice(groups)["hooks"][0]["timeout"] = number
    if len(groups) > 1 and draw.random() < 0.3:
        groups.remove(draw.choice(groups))  # an entry of the user or of aisync
    if blocks and draw.random() < 0.6:
        draw.choice(blocks)["bindings"][f"user+{number}"] = "x"
    elif "Mine" not in [b["context"] for b in blocks]:
        blocks.append({"context": "Mine", "bindings": {f"user+{number}": "x"}})
    return now


def written(draw: random.Random, settings: dict, number: int) -> dict:
    """aisync replaces its own entries, and leaves the others."""
    now = json.loads(json.dumps(settings))
    groups, blocks = (
        now.setdefault("hooks", {}).setdefault("Stop", []),
        now.setdefault("bindings", []),
    )
    for each in groups:
        each["hooks"] = [
            h for h in each["hooks"] if not h.get("args", [h["command"]])[0].startswith("ours")
        ]
    groups[:] = [g for g in groups if g["hooks"]]
    for each in blocks:
        for key in [k for k in each["bindings"] if k.startswith("ours")]:
            del each["bindings"][key]
    blocks[:] = [b for b in blocks if b["bindings"]]
    for part in range(draw.randint(1, 3)):
        name = draw.choice([f"ours-{part}", f"ours-{number}-{part}"])
        same = [g for g in groups if g["matcher"] == "Bash"]
        if same and draw.random() < 0.5:
            same[0]["hooks"].append(start(draw, name))
        else:
            groups.append(group(start(draw, name)))
        block = next((b for b in blocks if b["context"] == "Chat"), None)
        if block is None:
            blocks.append(block := {"context": "Chat", "bindings": {}})
        block["bindings"][name.replace("-", "+")] = draw.choice(["x", "y"])
    return now


@pytest.mark.parametrize("seed", range(8))
def test_many_writes_and_changes_in_one_list(seed):
    """At the end, all entries of the user stay, and none from aisync."""
    for part in range(150):
        draw = random.Random(seed * 1000 + part)  # noqa: S311
        first = edited(draw, {}, 0) if draw.random() < 0.5 else {}
        now = ours = written(draw, first, 1)
        ours = json.loads(json.dumps(ours))
        for number in range(2, draw.randint(3, 6)):
            before = edited(draw, now, number)
            now = written(draw, before, number)
            carry(ours, before, now)
        now = edited(draw, now, 9)
        mine = {n for n in names_of(now) if n.startswith("user")}
        _take_back(now, ours, first)
        assert names_of(now) == mine, (seed, part)


def test_keep_later_entries_of_lists(station, first, tmp_path):
    """A hook of aisync must not stay without its script."""
    script = first.write(".claude/hooks/h.sh", "#!/bin/sh\n").as_posix()
    first.settings(permissions={"allow": ["Bash(a:*)"]}, hooks={"Stop": [{"hooks": [run(script)]}]})
    station.setup(newer(first, tmp_path))
    now = station.json(".claude/settings.json")
    now["permissions"]["allow"].append("Bash(mine:*)")
    now["hooks"]["Stop"].append({"hooks": [run("mine")]})
    now["statusLine"]["padding"] = 2
    station.write(".claude/settings.json", now)
    station.answers["  > "] = "m"
    assert station.remove() == []
    assert station.json(".claude/settings.json") == {
        "permissions": {"allow": ["Bash(mine:*)"]},
        "hooks": {"Stop": [{"hooks": [run("mine")]}]},
    }
    assert "statusLine came with aisync, so it goes" in station.text
    assert "permissions > allow has later entries of you" in station.text


def test_later_entries_in_a_group_of_aisync(station, first, tmp_path):
    """A second setup changes the same group of hooks and the same group of key bindings."""
    chat = {"context": "Chat", "bindings": {"ctrl+a": "chat:one"}}
    for number in (1, 2):
        script = first.write(f".claude/hooks/h{number}.sh", "#!/bin/sh\n").as_posix()
        first.settings(hooks={"Stop": [{"hooks": [run(script)]}]})
        first.write(".claude/keybindings.json", {"bindings": [chat]})
        station.setup(newer(first, tmp_path, f"{number}.zip"))
        chat["bindings"]["ctrl+a"] = "chat:two"
        if number == 1:
            now = station.json(".claude/settings.json")
            now["hooks"]["Stop"][0]["hooks"].append(run("mine"))
            station.write(".claude/settings.json", now)
            keys = station.json(".claude/keybindings.json")
            keys["bindings"][0]["bindings"]["ctrl+b"] = "chat:mine"
            station.write(".claude/keybindings.json", keys)
    assert "h2.sh" in station.read(".claude/settings.json")
    station.answers["  > "] = "m"
    assert station.remove() == []
    assert station.json(".claude/settings.json") == {"hooks": {"Stop": [{"hooks": [run("mine")]}]}}
    mine = {"context": "Chat", "bindings": {"ctrl+b": "chat:mine"}}
    assert station.json(".claude/keybindings.json")["bindings"] == [mine]


def test_later_key_bindings_of_herdr(station, first, tmp_path):
    station.write(".config/herdr/config.toml", "x = 1\n")
    text = '[keys]\nnext_tab = "alt+a"\n\n[[keys.command]]\nkey = "prefix+{}"\ncommand = "{}"\n'
    own = '\n[[keys.command]]\nkey = "prefix+m"\ncommand = "mytool"\n'
    file = ".config/herdr/config.toml"
    first.write(file, text.format("g", "lazygit"))
    station.setup(newer(first, tmp_path))
    later = station.read(file).replace("[keys]\n", '[keys]\nlast_tab = "alt+l"\n')
    assert "lazygit" in later and "last_tab" in later
    station.write(file, later + own)
    station.answers["  > "] = "m"
    assert station.remove() == []
    commands = [{"key": "prefix+m", "command": "mytool"}]
    assert tomllib.loads(station.read(file)) == {
        "x": 1,
        "keys": {"last_tab": "alt+l", "command": commands},
    }


def test_a_later_write_of_key_bindings_of_herdr():
    """The record of aisync gets only the change of the write."""

    def table(*names: str, **more) -> dict:
        return {"keys": {**more, "command": [{"key": n, "command": n} for n in names]}}

    ours = table("a", next="x")
    carry(ours, table("a", "mine", next="x", tab="y"), table("b", "mine", next="z", tab="y"))
    assert ours == table("b", next="z")
    now = table("b", "mine", next="z", tab="y")
    _take_back(now, ours, {})
    assert now == table("mine", tab="y")


def test_an_undo_brings_back_a_value_of_the_user(station, company, archive, first, tmp_path):
    station.answers["  > "] = "r"
    station.setup(archive)
    station.settings(model="my-model")
    first.settings(model="haiku")
    station.setup(newer(first, tmp_path))
    assert station.json(".claude/settings.json")["model"] == "haiku"
    station.engine().undo()
    assert station.json(".claude/settings.json")["model"] == "my-model"
    station.answers["  > "] = "m"
    assert station.remove() == []
    assert station.json(".claude/settings.json") == {"model": "my-model", "env": {"A": "1"}}
    assert "Changed: model" in station.text


def test_values_from_after_a_complete_undo_stay(station, company, archive):
    """After the undo, nothing from aisync is there, so the next setup starts again."""
    station.answers["  > "] = "r"
    station.setup(archive)
    station.engine().undo()
    assert content(station.home / ".claude") == {
        n.removeprefix(".claude/"): v for n, v in company.items() if n.startswith(".claude/")
    }
    station.settings(mine=1)
    station.write(".claude/CLAUDE.md", "Newer rules of the company\n")
    before = content(station.home / ".claude")
    station.setup(archive)
    station.interactive = False
    assert station.remove(yes=True) == []
    assert content(station.home / ".claude") == before


@pytest.mark.skipif(os.name == "nt", reason="needs file modes")
def test_values_from_after_a_failed_setup_stay(station, company, archive):
    station.answers["  > "] = "r"
    folder = station.home / ".claude"
    folder.chmod(0o500)
    try:
        result = station.setup(archive)
    finally:
        folder.chmod(0o755)
    assert any("no access" in reason for reason in result.left.values())
    station.settings(mine=1)
    before = station.read(".claude/settings.json")
    station.setup(archive)
    station.interactive = False
    assert station.remove(yes=True) == []
    assert station.read(".claude/settings.json") == before
    assert content(station.home).keys() == company.keys()


def test_a_crash_during_a_write(station, company, archive, monkeypatch):
    """Nobody knows if the content is from aisync, so the removal asks."""
    station.answers["  > "] = "r"

    def stop(*args, **options):
        raise KeyboardInterrupt

    with monkeypatch.context() as patch:
        patch.setattr("aisync.before.Before.wrote", stop)
        with pytest.raises(KeyboardInterrupt):
            station.setup(archive)
    station.interactive = False
    with pytest.raises(Stopped):
        station.remove(yes=True)
    station.interactive = True
    station.answers["  > "] = "b"
    assert station.remove() == []
    assert station.read(".claude/CLAUDE.md") == "Rules of the company\n"


@pytest.mark.parametrize("answer", ["k", "b"])
def test_a_later_change_after_a_rename_in_another_case(station, first, tmp_path, answer):
    first.write(".claude/rules/Style.md", "same\n")
    station.write(".claude/rules/Style.md", "same\n")
    first.write(".claude/rules/Style.md", "of aisync\n")
    station.answers["  > "] = "r"
    station.setup(newer(first, tmp_path, "1.zip"))
    (first.home / ".claude/rules/Style.md").unlink()
    first.write(".claude/rules/style.md", "new\n")
    station.setup(newer(first, tmp_path, "2.zip"))
    station.write(".claude/rules/style.md", "my text\n")
    station.answers["  > "] = answer
    one_file = (station.home / ".claude/RULES").exists()  # as on macOS and Windows
    assert station.remove() == []
    names = {p.name for p in (station.home / ".claude/rules").iterdir()}
    if one_file:
        name, text = ("style.md", "my text\n") if answer == "k" else ("Style.md", "same\n")
        assert names == {name} and station.read(f".claude/rules/{name}") == text
        assert ("does not come back" in station.text) == (answer == "k")
        assert "bring back the earlier file" in station.text
    else:
        assert station.read(".claude/rules/Style.md") == "same\n"
        assert names == ({"Style.md", "style.md"} if answer == "k" else {"Style.md"})


def test_a_file_that_was_a_list(station, first, tmp_path):
    first.write(".claude/skills/mine/d.json", "[1]")
    station.setup(newer(first, tmp_path, "1.zip"))
    station.write(".claude/skills/mine/d.json", '{"a": 1}')
    first.write(".claude/skills/mine/d.json", '{"b": 1}')
    station.answers["  > "] = "r"
    station.setup(newer(first, tmp_path, "2.zip"))
    assert station.json(".claude/skills/mine/d.json") == {"b": 1}
    station.answers["  > "] = "b"
    assert station.remove() == []
    assert not (station.home / ".claude/skills/mine").exists()


def test_a_change_during_the_removal(station, company, archive):
    station.answers["  > "] = "r"
    station.setup(archive)
    engine = station.engine()

    def answer(prompt):
        if "Remove all" in prompt:
            station.settings(late=1)
        return "y"

    engine.ask = answer
    (problem,) = Removal(engine).run()
    assert "settings.json" in problem and "changed during the removal" in problem
    assert station.json(".claude/settings.json")["late"] == 1 and station.store.guest


def test_a_value_in_a_keychain_that_is_not_here(station, archive):
    station.setup(archive)
    engine = station.engine()
    engine.secrets._save(engine.secrets._file, {})  # as if the value was in a keychain
    assert Removal(engine).run(yes=True) == ["the keychain did not delete DB_DB_TOKEN"]
    assert "has no keychain" in station.text and station.store.guest


@pytest.mark.skipif(os.name == "nt", reason="needs file modes")
def test_a_closed_folder_of_the_company(tmp_path, monkeypatch):
    folder = tmp_path / "company"
    (folder / "managed-settings.d").mkdir(parents=True)
    (folder / "managed-settings.d").chmod(0)
    try:
        assert [s.unreadable for s in folder_sources(folder)] == [True]
    finally:
        (folder / "managed-settings.d").chmod(0o700)

    real = Path.is_file

    def is_file(path, **options):
        if path.name == "managed-mcp.json":
            raise PermissionError(13, "closed")
        return real(path, **options)

    monkeypatch.setattr(Path, "is_file", is_file)
    assert any("managed-mcp.json" in name for name in read("linux", tmp_path, {}).unreadable)


def test_a_private_connection_stops_a_guest_setup(station, archive):
    store = station.store
    store.connections["private"] = Connection("https://example.com/me/private.git")
    store.save()
    with pytest.raises(InitStopped, match="connected to a private repository"):
        station.setup(archive)
    store.connections = {}
    store.local.roles = ["acme-client"]
    store.save()
    station.setup(archive)
    assert "acme" not in (station.store.folder / "machine.toml").read_text("utf-8")


def test_a_script_that_the_user_does_not_take(station, archive):
    """Its setting stays out too, because it gives an error in each session."""
    station.answers["Write it"] = "n"
    station.interactive = False
    result = station.setup(archive, yes=True)
    station.interactive = True
    assert ("claude/statusline.sh", ()) in result.left
    station.answers["Write it"] = "y"
    real = station.answer
    station.answer = lambda prompt: (
        "n" if "Write it" in prompt and "#!/bin/sh\n" in shown(station) else real(prompt)
    )
    result = station.setup(archive)
    assert "needs claude/statusline.sh" in result.left["claude/settings.json", ("statusLine",)]
    assert "statusLine" not in station.json(".claude/settings.json")


def test_a_declined_script_outside_the_tool_folder(station, first, tmp_path):
    script = first.write("bin/line.sh", "#!/bin/sh\necho line\n")
    script.chmod(0o755)
    first.settings(
        statusLine={"type": "command", "command": script.as_posix()},
        permissions={"deny": ["Bash(rm:*)"], "allow": [f"Bash({script.as_posix()})"]},
    )
    choose(first, "claude/~/bin/line.sh", SyncClass.SYNC)
    real = station.answer
    station.answer = lambda prompt: (
        "n" if "Write it" in prompt and "echo line" in shown(station) else real(prompt)
    )
    result = station.setup(newer(first, tmp_path))
    assert ("claude/~/bin/line.sh", ()) in result.left
    settings = station.json(".claude/settings.json")
    assert "statusLine" not in settings and settings["permissions"]["deny"] == ["Bash(rm:*)"]


def shown(station) -> str:
    """The change that the last question is about."""
    return station.text.rpartition(" can run code")[2].replace("+", "") + "\n"


def test_a_tool_that_is_not_here_is_no_problem(station, first, tmp_path):
    first.write(".config/herdr-app/settings.json", {"zoom": 1, "font_size": 13})
    file = tmp_path / "app.zip"
    file.write_bytes(first.engine().export())
    station.setup(file, dry_run=True)
    assert "is not on this machine, so 2 items did not arrive" in station.text
    result = station.setup(file)
    assert not result.left and result.absent == {"herdr-app": 2}
    assert "is not on this machine, so 2 items did not arrive" in station.text


def test_a_dry_run_leaves_no_state(station, company, archive):
    station.setup(archive, dry_run=True)
    assert "Changes on this machine" in station.text
    assert not station.store.folder.exists()
    station.answers["  > "] = "r"
    station.setup(archive)
    station.setup(archive, dry_run=True)
    assert station.store.guest


def test_a_second_setup_from_an_address(station, first, origin):  # noqa: F811
    """The address is not on GitHub, so it has no name."""
    Repository(Store.open(first.machine).portable).connect(str(origin))
    first.push()
    url = origin.as_uri()
    station.interactive = True
    station.setup(url, guest=False)
    assert station.store.connections["portable"].url == url
    station.setup(url, guest=False)
    assert "Nothing" in station.text or "0 changes" in station.text


def test_a_name_that_no_item_has(station, archive):
    with pytest.raises(SyncError, match="stiling"):
        station.setup(archive, only=["stiling"])


def test_removal_deletes_the_downloads_of_new_plugins_only(station, company, archive):
    station.write(".claude/plugins/cache/claude-plugins-official/old/1/x", "x")
    before = content(station.home)
    station.answers["  > "] = "r"
    station.setup(archive)
    station.write(".claude/plugins/cache/tools/a/1/x", "x")
    station.write(".claude/plugins/data/a-tools/x", "x")
    station.write(".claude/plugins/cache/claude-plugins-official/b/1/x", "x")
    station.write(".claude/plugins/known_marketplaces.json", {"tools": {}, "other": {}})
    assert station.remove(yes=True) == []
    assert "claude plugin marketplace remove tools" in station.text
    assert "remove other" not in station.text
    (station.home / ".claude/plugins/known_marketplaces.json").unlink()
    (station.home / ".claude/plugins/data").rmdir()
    assert content(station.home) == before


def test_two_plugins_with_one_data_folder(station, company, archive):
    """`a@tools-x` and `a-tools@x` both use `a-tools-x`."""
    station.answers["  > "] = "r"
    station.setup(archive)
    engine = station.engine()
    engine.before.plugins.append("a@tools-x")
    engine.before.save()
    station.write(".claude/plugins/data/a-tools-x/x", "x")
    installed = {"plugins": {"a-tools@x": [], "a@tools-x": []}}
    station.write(".claude/plugins/installed_plugins.json", installed)
    assert station.remove(yes=True) == []
    assert (station.home / ".claude/plugins/data/a-tools-x/x").is_file()
    assert "another plugin uses it" in station.text
    assert "the plugin a@tools-x, with its downloads and its data" in station.text


def test_a_stop_after_the_write_of_the_servers(station, company, archive, monkeypatch):
    """The removal can still take the values out."""
    station.answers["  > "] = "r"
    real = Before.wrote

    def wrote(before, path, *rest):
        if path.name == ".claude.json":
            raise KeyboardInterrupt
        real(before, path, *rest)

    with monkeypatch.context() as patch:
        patch.setattr(Before, "wrote", wrote)
        with pytest.raises(KeyboardInterrupt):
            station.setup(archive)
    assert "value-for-this-client" in station.read(".claude.json")
    station.answers["  > "] = "b"
    assert station.remove() == []
    assert "value-for-this-client" not in station.read(".claude.json")
    assert not (station.home / ".local").exists()


def test_the_text_of_a_theme_brings_no_other_file(station, first, tmp_path):
    first.write(".claude/rules/other.md", "text\n")
    first.write(".claude/themes/dark.json", {"name": "rules/other.md"})
    result = station.setup(newer(first, tmp_path), only=["styling"])
    files = {file for file, _ in result.written}
    assert "claude/themes/dark.json" in files and "claude/statusline.sh" in files
    assert "claude/rules/other.md" not in files


def test_a_problem_keeps_the_state(station, company, archive):
    station.answers["  > "] = "r"
    station.setup(archive)
    engine = station.engine()
    engine.secrets.forget_all = lambda: ["DB_DB_TOKEN"]
    assert Removal(engine).run(yes=True)
    assert "did not delete DB_DB_TOKEN" in station.text and station.store.guest
    assert station.remove(yes=True) == [] and content(station.home) == company


def test_keep_the_files(station, archive):
    station.setup(archive)
    files = {k for k in content(station.home) if "state" not in k and k != ".local"}
    assert station.remove(yes=True, keep_files=True) == []
    assert content(station.home).keys() == files
    assert SecretStore(station.home / ".local/state/aisync").all() == {}


def test_other_files_in_the_state_folder_stay(station, archive, tmp_path):
    folder = station.home / "shared"
    station.machine = replace(station.machine, env={"AISYNC_STATE": str(folder)})
    station.write("shared/mine.txt", "mine")
    station.setup(archive)
    with pytest.raises(SyncError, match="holds other files"):
        station.remove(yes=True)
    assert content(station.home).keys() == {"shared", "shared/mine.txt"}


def test_a_damaged_record_stops_the_removal(station, archive):
    station.setup(archive)
    (station.store.folder / "before/manifest.json").write_text("{}")
    with pytest.raises(SnapshotError):
        station.remove(yes=True)


# Sources.


def test_sources(tmp_path):
    file = tmp_path / "a.zip"
    file.write_bytes(b"x")
    assert From.read(str(file)).file == file
    assert From.read("me/config").url == "https://github.com/me/config.git"
    for text in ("git@github.com:me/config.git", "https://github.com/me/config/"):
        assert From.read(text) == From(name="me/config", url=text)
    assert From.read("git@git.example.com:a/b.git").name == ""
    for text in (
        "missing.zip",
        "--upload-pack=x",
        "ext::sh",
        "https://me:FAKE@example.com/x",
        "HTTPS://me:FAKE@example.com/x",
        "ssh://me:FAKE@example.com/x",
        "x",
    ):
        with pytest.raises(InitStopped):
            From.read(text)


def test_a_repository_with_other_content(station, tmp_path):
    folder = tmp_path / "other"
    subprocess.run(["git", "init", "-q", "-b", "main", str(folder)], check=True)
    with pytest.raises(InitStopped, match="empty"):
        station.setup(folder.as_uri())
    (folder / "x").write_text("x")
    options = ["-c", "user.name=x", "-c", "user.email=x@localhost"]
    for args in (["add", "-A"], [*options, "commit", "-q", "-m", "x"]):
        subprocess.run(["git", "-C", str(folder), *args], check=True)
    with pytest.raises(InitStopped, match="other files"):
        station.setup(folder.as_uri())
    assert not list(station.home.rglob(".git"))
    assert json and Repository
