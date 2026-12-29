"""GitHub, the private repository, and archives. A fake `gh` answers, and git is real."""

import io
import json
import os
import shutil
import subprocess
import zipfile
from pathlib import Path

import pytest
from test_extensions import choose
from test_sync import Box, history

from aisync import cli, github, terminal
from aisync.archive import ArchiveError, unpack
from aisync.connect import Connector, InitStopped, remove_folder
from aisync.github import GitHub, GitHubError, accounts
from aisync.model import Item, SyncClass
from aisync.repository import BehindError
from aisync.secretstore import SecretStore
from aisync.store import Connection, Store, StoreError
from aisync.sync import Engine, Stopped, SyncError

SERVER = {"command": "node", "args": ["x"], "env": {"DB_TOKEN": "FAKE-value-0123456789"}}
PASSWORD = "invented long password 1"
MEMORY = "claude/projects/@home-work/memory"


class FakeGitHub:
    """Answers the calls of `gh`, and keeps each repository as a bare git folder."""

    def __init__(self, folder: Path):
        self.folder = folder
        self.repos: dict[str, dict] = {}
        self.logins = ["me", "me-at-work"]
        self.readers: list[str] = []
        self.online = True
        self.calls: list[tuple[str, str]] = []

    def path(self, name: str) -> Path:
        return self.folder / (name.replace("/", "_") + ".git")

    def add(self, name: str, visibility: str = "private") -> dict:
        subprocess.run(["git", "init", "-q", "--bare", "-b", "main", self.path(name)], check=True)
        self.repos[name] = {
            "id": len(self.repos) + 1,
            "full_name": name,
            "visibility": visibility,
            "permissions": {"push": True},
        }
        return self.repos[name]

    def __call__(self, args, env):
        assert "GITHUB_TOKEN" not in env
        if args[:2] == ["auth", "status"]:
            hosts = [
                {"login": n, "active": n == "me-at-work", "state": "success"} for n in self.logins
            ]
            return 0, json.dumps({"hosts": {"github.com": hosts}}), ""
        if args[:2] == ["auth", "token"]:
            login = args[-1]
            return (0, f"token-{login}\n", "") if login in self.logins else (1, "", "no")
        path = args[3]
        self.calls.append((env["GH_TOKEN"].removeprefix("token-"), path))
        if not self.online:
            return 1, "", "error connecting to api.github.com"
        answer = self.answer(path, args)
        return (0, json.dumps(answer), "") if answer is not None else (1, "", "gh: HTTP 404")

    def answer(self, path, args):
        fields = dict(a.split("=", 1) for a in args if "=" in a)
        if path in ("user/repos", "orgs/team/repos"):
            assert fields["private"] == "true"
            return self.add(("me/" if path == "user/repos" else "team/") + fields["name"])
        if path.startswith("user/orgs"):
            return [{"login": "team"}]
        if path == "orgs/team":
            return {"default_repository_permission": "read"}
        if path.startswith("orgs/team/members"):
            return [{"login": "me"}, {"login": "other"}]
        if path.startswith("repositories/"):
            return next((r for r in self.repos.values() if str(r["id"]) == path[13:]), None)
        name = "/".join(path.split("/")[1:3])
        if path.split("?")[0].endswith("/collaborators"):
            return [{"login": n} for n in ("me", *self.readers)]
        return self.repos.get(name)


@pytest.fixture
def hub(tmp_path, monkeypatch) -> FakeGitHub:
    fake = FakeGitHub(tmp_path)
    monkeypatch.setattr(github, "run_gh", fake)
    monkeypatch.setenv("GITHUB_TOKEN", "from the environment")
    return fake


class Real(Box):
    """A machine that uses the real check, against the fake GitHub."""

    def __init__(self, home, hub, os_name="macos"):
        super().__init__(home, os_name)
        self.hub = hub

    def init(self, kind="portable", **answers):
        # The menu lists the active account first, and the account of the user second.
        menus = iter(["1"] if kind == "private" else ["2", "1"])
        self.answers = {**answers, "Name of": ""}

        def answer(prompt):
            return next(menus) if prompt == "  > " else self.answer(prompt)

        store = Store.open(self.machine)
        connector = Connector(
            self.machine, store, answer, self.said.append,
            url_of=lambda repo: str(self.hub.path(repo.name)),
        )  # fmt: skip
        result = connector.init(kind)
        self.answers = {}
        return result

    def side(self, private=False, run="r") -> Engine:
        store = Store.open(self.machine)
        return Engine(
            self.machine, store, SecretStore(store.folder), self.interactive, self.answer,
            self.hidden, self.said.append, scan=self.scan, private=private, run=run,
        )  # fmt: skip

    def hidden(self, prompt):
        return self.answers.get("hidden", PASSWORD)

    def opt_in(self, place: str, role: str) -> None:
        store = Store.open(self.machine)
        store.opt_in(cli._find(self.machine, store, place), role)
        store.save()

    def role(self, name: str) -> None:
        store = Store.open(self.machine)
        store.add_role(name)
        store.save()

    @property
    def memory(self) -> Path:
        name = "".join(c if c.isascii() and c.isalnum() else "-" for c in str(self.home))
        return self.home / f".claude/projects/{name}-work/memory"


def ordered(*answers):
    left = list(answers)
    return lambda prompt: left.pop(0)


@pytest.fixture
def one(tmp_path, hub) -> Real:
    box = Real(tmp_path / "one", hub)
    box.settings(model="opus", env={"OTEL_EXPORTER_OTLP_ENDPOINT": "https://otel.acme.example"})
    box.write(".claude/CLAUDE.md", "rules\n")
    box.memory.mkdir(parents=True)
    (box.memory / "MEMORY.md").write_text("FAKE-memory\n")
    box.init()
    return box


@pytest.fixture
def two(tmp_path, hub, one) -> Real:
    one.side().push(yes=True)
    box = Real(tmp_path / "two", hub)
    box.init()
    return box


def test_init_asks_for_the_account_and_pins_it(one, hub):
    connection = Store.open(one.machine).connections["portable"]
    assert (connection.account, connection.name, connection.id) == ("me", "me/ai-tools-config", 1)
    assert any("me-at-work" in line for line in one.said)
    assert {login for login, _ in hub.calls} == {"me"}
    assert hub.repos["me/ai-tools-config"]["visibility"] == "private"
    hub.calls.clear()
    one.side().push(yes=True)
    assert {login for login, _ in hub.calls} == {"me"}  # me-at-work is the active account


def test_token_goes_to_git_in_the_environment(hub):
    values = GitHub("me").git_environment("https://github.com/me/x.git")
    header = "http.https://github.com/me/x.git.extraheader"
    assert values["GIT_CONFIG_KEY_0"] == values["GIT_CONFIG_KEY_1"] == header
    assert values["GIT_CONFIG_VALUE_0"] == ""  # removes a header from the files of the user
    assert "token-me" not in str(values)  # it is encoded
    with pytest.raises(GitHubError, match="not signed in"):
        GitHub("nobody").token()
    assert accounts() == ["me-at-work", "me"]


def test_git_configuration_cannot_change_the_account(hub, tmp_path):
    rule = '[url "git@github.com:"]\n\tinsteadOf = https://github.com/\n'
    helper = "[credential]\n\thelper = another-account\n"
    (tmp_path / "global").write_text(rule + helper)
    url = "https://github.com/me/x.git"
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env["GIT_CONFIG_GLOBAL"] = str(tmp_path / "global")

    def git(*args, **extra):
        run = subprocess.run(["git", *args], env=env | extra, capture_output=True, text=True)
        return run.stdout.strip()

    assert git("ls-remote", "--get-url", url) == "git@github.com:me/x.git"
    pinned = GitHub("me").git_environment(url)
    assert git("ls-remote", "--get-url", url, **pinned) == url
    assert git("config", "credential.helper", **pinned) == ""


def test_stopped_pull_does_not_bring_back_an_old_vault(one, two, hub, monkeypatch):
    from aisync.repository import Repository
    from aisync.secretcli import vault_file

    one.init("private")
    first, second = (vault_file(Store.open(b.machine)) for b in (one, two))
    first.parent.mkdir(parents=True, exist_ok=True)
    first.write_bytes(b"old vault")
    one.side(True).push(yes=True)
    two.init("private")
    two.side(True).pull()
    first.write_bytes(b"new vault")
    one.side(True).push(yes=True)
    two.side(True).pull(dry_run=True)
    assert second.read_bytes() == b"old vault"
    with monkeypatch.context() as patch:
        patch.setattr(Repository, "advance", lambda self: 1 / 0)
        with pytest.raises(ZeroDivisionError):
            two.side(True).pull()
    two.side(True).pull()
    two.side(True).push(yes=True)
    one.side(True).pull()
    assert first.read_bytes() == second.read_bytes() == b"new vault"


def test_organization_shows_its_members(tmp_path, hub):
    box = Real(tmp_path / "x", hub)
    answers = ordered("", "2", "2", "", "n")
    connector = Connector(box.machine, Store.open(box.machine), answers, box.said.append)
    with pytest.raises(InitStopped):
        connector.init()
    assert "team has 2 members. Their access to each repository: read" in box.text
    assert not hub.repos and not Store.open(box.machine).connections


@pytest.mark.parametrize("visibility", ["public", "internal"])
def test_a_repository_that_others_can_read(one, hub, visibility):
    hub.repos["me/ai-tools-config"]["visibility"] = visibility
    before = history(hub.path("me/ai-tools-config"))
    with pytest.raises(StoreError, match=f"{visibility}.*replace each secret"):
        one.side().push(yes=True)
    assert history(hub.path("me/ai-tools-config")) == before
    one.side().pull(yes=True)
    assert "Warning" in one.text


def test_push_stops_if_the_check_fails(one, hub):
    hub.online = False
    with pytest.raises(StoreError, match="cannot check"):
        one.side().push(yes=True)


def test_another_repository_with_the_same_name(one, hub):
    hub.repos["me/ai-tools-config"]["id"] = 99
    for action in (one.side().push, one.side().pull):
        with pytest.raises(StoreError):
            action(yes=True)


def test_init_refuses_public_and_foreign_repositories(tmp_path, hub):
    box = Real(tmp_path / "x", hub)
    hub.add("me/ai-tools-config", "public")
    with pytest.raises(InitStopped, match="public"):
        box.init()
    hub.repos["me/ai-tools-config"]["visibility"] = "private"
    work = tmp_path / "work"
    subprocess.run(["git", "clone", "-q", hub.path("me/ai-tools-config"), work], check=True)
    (work / "app.py").write_text("x")
    git = ["git", "-C", str(work), "-c", "user.name=x", "-c", "user.email=x@localhost"]
    subprocess.run([*git, "add", "."], check=True)
    subprocess.run([*git, "commit", "-q", "-m", "x"], check=True)
    subprocess.run([*git, "push", "-q", "origin", "HEAD:main"], check=True)
    with pytest.raises(InitStopped, match="other files"):
        box.init()
    assert not Store.open(box.machine).portable.exists()


def test_the_portable_repository_cannot_be_the_private_one(one):
    one.side().push(yes=True)
    with pytest.raises(InitStopped, match="in use"):
        one.init("private", **{"Name of the repository": "ai-tools-config"})


def test_deploy_key_can_only_pull(two, hub, tmp_path):
    guest = Real(tmp_path / "guest", hub)
    connector = Connector(guest.machine, Store.open(guest.machine), guest.answer, print)
    connector.read_only(str(hub.path("me/ai-tools-config")))
    hub.logins = []
    guest.side().pull(yes=True)
    assert guest.read(".claude/CLAUDE.md") == "rules\n"
    with pytest.raises(StoreError, match="can only pull"):
        guest.side().push(yes=True)
    for url in ("https://me:FAKE@host/x", "ext::sh -c x", "--upload-pack=x"):
        with pytest.raises(InitStopped):
            connector.read_only(url)


def test_newer_format_stops(one, hub):
    one.side().push(yes=True)
    store = Store.open(one.machine)
    with pytest.raises(StoreError, match="upgrade"):
        store.join(store.shared, b"", b"format = 99\n")


def test_nothing_private_without_an_opt_in(one, two, hub):
    two.side().pull()
    assert list(hub.repos) == ["me/ai-tools-config"]
    assert not two.memory.exists()


def test_opt_in_for_one_memory_folder(one, two, hub, tmp_path):
    two.side().pull()
    one.init("private")
    one.opt_in(MEMORY, "personal")
    one.side().push(yes=True)
    one.side(True).push(yes=True)
    portable, private = (hub.path(f"me/ai-tools-config{end}") for end in ("", "-private"))
    assert b"FAKE-memory" in history(private)

    two.init("private")
    two.side().pull()
    two.side(True).pull()
    assert not two.memory.exists()  # this machine does not have the role
    two.role("personal")
    two.side(True).pull()
    assert (two.memory / "MEMORY.md").read_text() == "FAKE-memory\n"

    (two.memory / "MEMORY.md").write_text("FAKE-memory\nmore\n")
    assert two.side().push(yes=True).written == []
    assert two.side(True).push(yes=True).written
    one.side(True).pull()
    assert (one.memory / "MEMORY.md").read_text() == "FAKE-memory\nmore\n"

    # The user takes the item back. Each machine keeps its files.
    store = Store.open(one.machine)
    store.choose(cli._find(one.machine, store, MEMORY), SyncClass.ACCOUNT)
    store.save()
    assert one.side(True).push(yes=True).written
    two.side(True).pull()
    assert (two.memory / "MEMORY.md").exists() and (one.memory / "MEMORY.md").exists()

    names = [b"FAKE-memory", b"personal", b"otel.acme", one.home.name.encode() + b"-work"]
    for machine in (one, two):
        names.append(Store.open(machine.machine).machine_id.encode())
    objects = history(portable)
    assert not [n for n in names if n in objects]


def test_machine_values_return_to_the_same_machine(one, two, hub, tmp_path):
    two.side().pull()
    one.init("private")
    store = Store.open(one.machine)
    item = Item("claude", "settings.json", SyncClass.SYNC, key=("model",))
    store.choose(item, SyncClass.MACHINE)
    store.save()
    one.settings(model="mine")
    assert one.side().push(yes=True).written == []
    one.side(True).push(yes=True)
    name = Store.open(one.machine).machine_id
    assert b"mine" not in history(hub.path("me/ai-tools-config"))

    two.init("private")
    two.side().pull()
    two.side(True).pull()
    assert two.json(".claude/settings.json")["model"] == "opus"

    again = Real(tmp_path / "again", hub)
    again.init(**{"Name of this machine": name})
    again.init("private")
    again.side().pull()
    again.side(True).pull()
    assert again.json(".claude/settings.json")["model"] == "mine"
    assert again.side().push(yes=True).written == []
    assert again.side(True).push(yes=True).written == []


def test_undo_covers_both_repositories(one, two):
    one.init("private")
    one.opt_in(MEMORY, "personal")
    one.side(True).push(yes=True)
    two.init("private")
    two.role("personal")
    two.side(run="a").pull()
    two.side(True, run="a").pull()
    assert two.memory.exists() and (two.home / ".claude/CLAUDE.md").exists()
    assert two.side().undo() == []
    assert not two.memory.exists() and not (two.home / ".claude/CLAUDE.md").exists()
    two.side(True).pull()
    assert two.memory.exists()


def test_vault_travels_and_merges(one, two, hub):
    from aisync import secretcli, vault

    one.init("private")
    store = Store.open(one.machine)
    file = secretcli.vault_file(store)
    file.parent.mkdir(parents=True, exist_ok=True)
    file.write_bytes(b"the first vault")
    one.side(True).push(yes=True)
    two.init("private")
    two.side(True).pull()
    other = secretcli.vault_file(Store.open(two.machine))
    assert other.read_bytes() == file.read_bytes()

    vault.save(file, {"A": vault.Entry("VALUE-A"), "B": vault.Entry("VALUE-B")}, PASSWORD)
    vault.save(other, {"A": vault.Entry("VALUE-A"), "C": vault.Entry("VALUE-C")}, PASSWORD)
    one.side(True).push(yes=True)
    two.interactive = False
    with pytest.raises(SyncError, match="vault changed"):
        two.side(True).pull(yes=True)
    two.interactive = True
    two.side(True).pull()
    assert set(vault.unseal(other.read_bytes(), PASSWORD)) == {"A", "B", "C"}
    assert b"VALUE" not in history(hub.path("me/ai-tools-config-private"))
    assert b"age-encryption" not in history(hub.path("me/ai-tools-config"))


def test_private_mod(one, two, hub):
    folder = ".claude/dev-mods/s/secret-mod"
    one.write(f"{folder}/.claude-plugin/plugin.json", {"name": "secret-mod"})
    one.init("private")
    store = Store.open(one.machine)
    store.choose(cli._find(one.machine, store, "claude/@plugins/secret-mod"), SyncClass.ACCOUNT)
    store.save()
    one.opt_in("claude/@plugins/secret-mod", "personal")
    one.side().push(yes=True)
    one.side(True).push(yes=True)
    assert b"secret-mod" not in history(hub.path("me/ai-tools-config"))
    two.init("private")
    two.role("personal")
    two.side(True).pull()
    managed = two.home / ".claude/aisync-plugins"
    assert (managed / "secret-mod/.claude-plugin/plugin.json").is_file()
    assert "claude plugin install secret-mod@aisync" in two.text
    # The user ran the two commands. The name still does not reach the first repository.
    two.side().pull()
    source = {"source": {"source": "directory", "path": str(managed)}}
    two.settings(
        extraKnownMarketplaces={"aisync": source}, enabledPlugins={"secret-mod@aisync": True}
    )
    two.side().push(yes=True)
    assert b"secret-mod" not in history(hub.path("me/ai-tools-config"))


def test_a_damaged_private_plugin_is_no_deletion(one, hub):
    folder = one.home / ".claude/dev-mods/s1/secret-mod"
    one.write(".claude/dev-mods/s1/secret-mod/.claude-plugin/plugin.json", {"name": "secret-mod"})
    one.init("private")
    choose(one, "claude/@plugins/secret-mod", SyncClass.ACCOUNT)
    one.opt_in("claude/@plugins/secret-mod", "personal")
    one.side(True).push(yes=True)
    stored = b"secret-mod"
    private = hub.path("me/ai-tools-config-private")
    assert stored in listing(private)
    (folder / ".claude-plugin/plugin.json").write_text("{", encoding="utf-8")
    one.side(True).push(yes=True)
    assert stored in listing(private)
    shutil.rmtree(folder)  # Claude Code deletes old mods
    one.side(True).push(yes=True)
    assert stored in listing(private)


def listing(folder: Path) -> bytes:
    """The names of the files in the last commit."""
    command = ["git", "-C", str(folder), "ls-tree", "-r", "--name-only", "main"]
    return subprocess.run(command, capture_output=True, check=True).stdout


def test_items_that_cannot_opt_in(one):
    hook = ("hooks", "Stop", "0", "hooks", "0")
    store = Store.open(one.machine)
    for item in (
        Item("claude", ".credentials.json", SyncClass.NEVER),
        Item("claude", "x", SyncClass.ASK, locked=True),
        Item("claude", "CLAUDE.md", SyncClass.SYNC),
        Item("claude", "settings.json", SyncClass.ACCOUNT, key=hook),
    ):
        with pytest.raises(StoreError):
            store.opt_in(item, "personal")
    with pytest.raises(StoreError, match="role"):
        store.opt_in(Item("claude", "x", SyncClass.ACCOUNT), "../x")


# Archives.


@pytest.fixture
def alone(tmp_path) -> Box:
    """A machine without any repository."""
    box = Real(tmp_path / "alone", None)
    box.settings(model="opus")
    box.write(".claude/CLAUDE.md", f"See {box.home.as_posix()}/x\n")
    server = {"command": "npx", "env": {"API_TOKEN": "FAKE-secret-value"}}
    box.write(".claude.json", {"mcpServers": {"db": server}, "oauthAccount": {"id": "FAKE-id"}})
    box.memory.mkdir(parents=True)
    (box.memory / "MEMORY.md").write_text("FAKE-memory\n")
    return box


def contents(archive: bytes) -> bytes:
    with zipfile.ZipFile(io.BytesIO(archive)) as pack:
        return b"\n".join(name.encode() + pack.read(name) for name in pack.namelist())


def test_export_and_restore(alone, tmp_path):
    archive = alone.side().export()
    text = contents(archive)
    hidden = [b"FAKE-secret-value", b"FAKE-id", b"FAKE-memory", alone.home.as_posix().encode()]
    assert not [n for n in hidden if n in text]
    assert "DB_API_TOKEN" in alone.text
    manifest = json.loads(zipfile.ZipFile(io.BytesIO(archive)).read("manifest.json"))
    assert manifest["os"] == "macos" and manifest["secrets"] == ["DB_API_TOKEN"]

    new = Real(tmp_path / "new", None, "linux")
    result = new.side().restore(archive, only=["claude/CLAUDE.md"])
    assert new.read(".claude/CLAUDE.md") == f"See {new.home.as_posix()}/x\n"
    assert not (new.home / ".claude/settings.json").exists() and not result.left
    new.answers = {"hidden": ""}
    result = new.side().restore(archive)
    assert new.json(".claude/settings.json") == {"model": "opus"}
    assert "DB_API_TOKEN" in str(result.left)
    new.answers = {}
    new.side().undo()
    assert not (new.home / ".claude/settings.json").exists()


def test_restore_asks_for_different_content(alone, tmp_path):
    archive = alone.side().export()
    new = Real(tmp_path / "new", None)
    new.settings(model="mine")
    new.write(".claude/CLAUDE.md", "mine\n")
    new.interactive = False
    new.side().restore(archive, yes=True)
    assert new.read(".claude/CLAUDE.md") == "mine\n"
    new.interactive, new.answers = True, {"  > ": "rr"}
    new.questions.clear()
    new.side().restore(archive)
    assert new.json(".claude/settings.json")["model"] == "opus"
    assert new.questions.count("  > ") == 1


def test_archive_with_secrets(alone, tmp_path):
    alone.answers = {"Generate": "n"}
    archive = alone.side().export(with_secrets=True)
    assert b"FAKE-secret-value" not in contents(archive)
    new = Real(tmp_path / "new", None)
    assert not new.side().restore(archive).left
    assert new.json(".claude.json")["mcpServers"]["db"]["env"]["API_TOKEN"] == "FAKE-secret-value"


def test_full_archive_is_encrypted(alone, tmp_path):
    alone.answers = {"Generate": "n"}
    archive = alone.side().export(full=True, with_secrets=True)
    assert archive.startswith(b"age-encryption.org/")
    assert MEMORY in alone.text
    new = Real(tmp_path / "new", None)
    result = new.side().restore(archive)
    assert not result.left
    assert (new.memory / "MEMORY.md").read_text() == "FAKE-memory\n"
    assert new.read(".claude/CLAUDE.md") == f"See {new.home.as_posix()}/x\n"
    assert "oauthAccount" not in new.json(".claude.json")
    new.answers = {"hidden": "a wrong password"}
    with pytest.raises(ArchiveError, match="password"):
        new.side().restore(archive)
    alone.interactive = False
    with pytest.raises(Stopped):
        alone.side().export(full=True)


def changed(archive: bytes, change) -> bytes:
    with zipfile.ZipFile(io.BytesIO(archive)) as pack:
        files = {n: pack.read(n) for n in pack.namelist()}
    change(files)
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w") as pack:
        for name, content in files.items():
            pack.writestr(name, content)
    return output.getvalue()


def test_changed_archives_stop(alone, tmp_path):
    archive = alone.side().export()
    claude = "portable/base/claude/CLAUDE.md"
    cases = {
        "checksum": lambda f: f.update({claude: b"evil"}),
        "not valid": lambda f: f.update({"portable/../../evil": b"x"}),
        "manifest": lambda f: f.update({"portable/base/claude/new.md": b"x"}),
        "not an aisync archive": lambda f: f.pop("manifest.json"),
    }
    new = Real(tmp_path / "new", None)
    for text, change in cases.items():
        with pytest.raises(ArchiveError, match=text) as error:
            new.side().restore(changed(archive, change), yes=True)
        assert text != "not valid" or "portable/../../evil" in str(error.value)
    for content in (b"", b"PK\x03\x04junk", archive[:200]):
        with pytest.raises(ArchiveError):
            unpack(content)
    assert not (new.home / ".claude").exists()


def test_an_archive_with_an_unknown_method_names_the_problem(alone):
    archive = bytearray(alone.side().export())
    for mark, place in ((b"PK\x03\x04", 8), (b"PK\x01\x02", 10)):
        archive[archive.index(mark) + place] = 99  # the number of the method in the header
    with pytest.raises(ArchiveError, match="a method that aisync does not know"):
        unpack(bytes(archive))


def test_cli_init_connects_with_and_without_an_account(hub, monkeypatch, tmp_path, capsys):
    from aisync.machine import Machine

    monkeypatch.setattr(terminal, "attended", lambda: True)
    monkeypatch.setattr(terminal, "agent", lambda: False)
    Real(tmp_path / "one", hub).init()
    address = str(hub.path("me/ai-tools-config"))
    reader = Real(tmp_path / "reader", hub)
    monkeypatch.setattr(Machine, "current", lambda: reader.machine)
    assert cli.main(["init", "--read-only", address]) == 0
    assert capsys.readouterr().out.endswith("Connected. This machine can only pull.\n")
    assert Store.open(reader.machine).connections["portable"].url == address

    writer = Real(tmp_path / "writer", hub)
    monkeypatch.setattr(Machine, "current", lambda: writer.machine)
    known = Store.open(reader.machine).connections["portable"]
    monkeypatch.setattr(cli.Connector, "init", lambda self, kind: known)
    assert cli.main(["init"]) == 0
    output = capsys.readouterr().out
    assert f"Connected to {known.name}." in output
    assert "Next: aisync check" in output


def test_cli_export_does_not_replace_a_file(alone, monkeypatch, tmp_path, capsys):
    from aisync.machine import Machine

    monkeypatch.setattr(Machine, "current", lambda: alone.machine)
    file = tmp_path / "x.zip"
    file.write_text("mine")
    assert cli.main(["export", str(file)]) == 2
    assert file.read_text() == "mine"
    for command in (["init"], ["opt-in", MEMORY, "--role", "x"]):
        assert cli.main(command) == 2
        assert "terminal" in capsys.readouterr().err
    monkeypatch.setattr(terminal, "attended", lambda: True)
    assert cli.main(["role", "personal"]) == 0
    assert cli.main(["status"]) == 0
    assert "No repository is connected" in capsys.readouterr().out


@pytest.mark.skipif(os.name == "nt", reason="needs file modes")
def test_archive_file_is_private(alone, monkeypatch, tmp_path):
    from aisync.machine import Machine

    monkeypatch.setattr(Machine, "current", lambda: alone.machine)
    monkeypatch.setattr(cli.Engine, "export", lambda self, **options: b"x")
    assert cli.main(["export", str(tmp_path / "a.zip")]) == 0
    assert (tmp_path / "a.zip").stat().st_mode & 0o077 == 0


def test_connection_record(one):
    store = Store.open(one.machine)
    assert isinstance(store.connections["portable"], Connection)
    assert "me/ai-tools-config" not in (store.portable / "aisync.toml").read_text("utf-8")


def test_the_first_pull_uses_the_vault(one, two, hub):
    from aisync import secretcli, vault

    one.write(".claude.json", {"mcpServers": {"db": SERVER}})
    one.side().push(yes=True)
    name = next(iter(one.side().secrets.all()))
    file = secretcli.vault_file(Store.open(one.machine))
    vault.save(file, {name: vault.Entry(SERVER["env"]["DB_TOKEN"])}, PASSWORD)
    one.init("private")
    vault.save(file, {name: vault.Entry(SERVER["env"]["DB_TOKEN"])}, PASSWORD)
    one.side(True).push(yes=True)

    two.init("private")  # connects both, but the vault has no file on this machine yet
    assert not secretcli.vault_file(Store.open(two.machine)).exists()
    assert not two.side().pull().left
    assert two.json(".claude.json")["mcpServers"]["db"] == SERVER


def test_a_new_repository_after_a_leak(one, two, hub):
    """The steps of the guide. The tool does not find this secret, and it knows a client."""
    name, rule, client = "me/ai-tools-config", ".claude/rules/r.md", ".claude/rules/work.md"
    one.write(rule, "The door opens with old-blue-sky.\n")
    one.write(".claude/CLAUDE.md", "Shared rules\n")
    one.side().push(yes=True)
    two.side().pull(yes=True)
    for machine in (one, two):
        store = Store.open(machine.machine)
        store.markers.append("Globex")
        store.save()
        machine.write(client, "Notes about Globex\n")
        machine.write(".claude/skills/billing/SKILL.md", "For one client\n")
        store.choose(cli._find(machine.machine, store, "claude/skills/billing"), SyncClass.ACCOUNT)
        store.save()

    # Steps 2 and 3.
    one.write(rule, "The door opens with new-red-sun.\n")
    store = Store.open(one.machine)
    store.choose(cli._find(one.machine, store, "claude/rules/r.md"), SyncClass.ACCOUNT)
    store.save()
    one.answers = {"": "y"}
    one.side().push()
    # Step 4: each machine pulls, and then changes to a new repository.
    two.side().pull(yes=True)
    assert not (two.home / rule).exists() and (one.home / rule).exists()
    hub.repos.pop(name)
    hub.repos["gone"] = {"id": 0}
    remove_folder(hub.path(name))
    for machine in (one, two):
        machine.init(**{"Connect to another repository": "y"})
        machine.side().pull(yes=True)
        machine.interactive = False
        machine.side().push(yes=True)
    history = subprocess.run(
        ["git", "-C", hub.path(name), "log", "-p", "--all"], capture_output=True, check=True
    ).stdout
    assert b"Shared rules" in history
    for text in (b"old-blue-sky", b"new-red-sun", b"Globex", b"one client", b"billing"):
        assert text not in history
    assert one.read(rule) == "The door opens with new-red-sun.\n"


def test_a_new_vault_when_the_repository_has_a_newer_one(one, two, hub):
    """The password is lost, so the pull must not ask for it."""
    from aisync import secretcli, vault

    one.init("private")
    two.init("private")
    two.side(True).push(yes=True)
    file = secretcli.vault_file(Store.open(one.machine))
    vault.save(file, {"A": vault.Entry("VALUE-A")}, PASSWORD + "lost")
    one.side(True).pull()
    one.side(True).push(yes=True)

    store, values = Store.open(two.machine), {"A": "VALUE-A", "B": "VALUE-B"}
    answers = iter([PASSWORD, PASSWORD])
    confirm = iter(["y", "n"])
    options = {"say": two.said.append, "fresh": True}
    assert secretcli.backup(
        store, values, {}, lambda _: next(answers), lambda _: next(confirm), **options
    )
    with pytest.raises(BehindError):
        two.side(True).push(yes=True)
    two.interactive = False
    two.side(True).pull(yes=True)
    assert "replaces the one in the repository" in two.text
    two.side(True).push(yes=True)
    one.side(True).pull()
    assert set(vault.unseal(file.read_bytes(), PASSWORD)) == {"A", "B"}
    assert not (store.folder / secretcli.NEW_VAULT).exists()


def test_fill_after_a_restore(alone, tmp_path):
    from aisync import secretcli

    alone.write(".claude.json", {"mcpServers": {"db": SERVER}})
    archive = alone.side().export()
    new = Real(tmp_path / "new", None)
    new.answers = {"hidden": ""}
    result = new.side().restore(archive)
    assert "aisync secrets fill" in str(result.left)
    store = Store.open(new.machine)
    secrets = SecretStore(store.folder)
    assert "claude/.claude.json > mcpServers > db" in str(secretcli.needed_names(store))
    assert secretcli.fill(store, secrets, lambda prompt: "VALUE-1", new.said.append) == []
    assert secretcli.needed_names(store) == {}
    assert not new.side().restore(archive).left


def test_a_stop_during_init_deletes_nothing(one, two, hub, monkeypatch):
    """The record of the last sync must not stay next to a new and empty clone."""
    one.side().push(yes=True)
    store = Store.open(one.machine)
    record = store.folder / "synced.json"
    assert record.is_file()
    monkeypatch.setattr(Path, "rename", lambda *a: (_ for _ in ()).throw(KeyboardInterrupt))
    with pytest.raises(KeyboardInterrupt):
        one.init(**{"Name of the repository": "another-config"})
    assert not record.exists()


def test_the_messages_for_an_item_that_becomes_portable(one, hub):
    name = "claude/rules/client.md"
    one.write(".claude/rules/client.md", "text\n")
    choose(one, name, SyncClass.ACCOUNT)
    one.init("private")
    one.opt_in(name, "personal")
    one.side().push(yes=True)
    one.side(True).push(yes=True)
    portable, private = (hub.path(f"me/ai-tools-config{end}") for end in ("", "-private"))
    assert "rules/client.md" in listing(private).decode()
    choose(one, name, SyncClass.SYNC)
    for side in (False, True):
        one.said.clear()
        one.side(side).push(yes=True)
        assert "not sent" not in one.text
    assert "- claude/rules/client.md" in one.text
    assert "rules/client.md" in listing(portable).decode()
    assert "rules/client.md" not in listing(private).decode()


# A secret in the items of two repositories.


def commit_files(folder: Path) -> str:
    command = ["git", "-C", str(folder), "grep", "-h", "", "main"]
    return subprocess.run(command, capture_output=True, check=True).stdout.decode()


def server(machine, token: str) -> None:
    data = {"mcpServers": {"db": {"command": "x", "env": {"TOKEN": token}}}}
    machine.write(".claude.json", data)
    choose(machine, "claude/.claude.json > mcpServers > db", SyncClass.SYNC)


def to_private(machine, place: str) -> None:
    choose(machine, place, SyncClass.ACCOUNT)
    machine.role("personal")
    machine.opt_in(place, "personal")


@pytest.mark.parametrize("answer", ["y", "n"])
def test_a_short_value_in_an_item_that_changes_the_repository(one, two, hub, answer):
    server(one, "long-tok-1")
    one.write(".claude/rules/client.md", "Use long-tok-1 here.\n")
    one.side().push(yes=True)
    two.answers = {"hidden": "zq7xk"}
    two.side().pull()
    assert (two.home / ".claude/rules/client.md").read_text() == "Use zq7xk here.\n"
    two.init("private")
    to_private(two, "claude/rules/client.md")
    two.answers = {"Delete the copy": answer}
    two.side().push()
    two.write(".claude/rules/client.md", "Use zq7xk here, please.\n")
    two.side(True).push(yes=True)
    portable, private = (hub.path(f"me/ai-tools-config{end}") for end in ("", "-private"))
    assert "Use ${aisync:secret:DB_TOKEN} here, please." in commit_files(private)
    assert b"zq7xk" not in history(private) and b"zq7xk" not in history(portable)
    assert not (Store.open(two.machine).folder / "moved.json").exists()


@pytest.mark.parametrize("old", ["long-tok-1", "zq7xk"])
def test_an_old_value_in_the_other_repository(one, two, hub, old):
    server(one, "long-tok-1")
    one.write(".claude/rules/client.md", "Use long-tok-1 here.\n")
    one.side().push(yes=True)
    two.answers = {"hidden": old}
    two.side().pull()
    two.init("private")
    to_private(two, "claude/rules/client.md")
    two.side().push()
    two.side(True).push(yes=True)
    server(two, "long-tok-9")
    two.write(".claude/CLAUDE.md", "changed\n")
    two.side().push(yes=True)
    two.side(True).push(yes=True)
    private = hub.path("me/ai-tools-config-private")
    assert "Use ${aisync:secret:DB_TOKEN_2} here." in commit_files(private)
    assert old.encode() not in history(private)
    stored = SecretStore(Store.open(two.machine).folder).all()
    assert (stored["DB_TOKEN"], stored["DB_TOKEN_2"]) == ("long-tok-9", old)


def test_a_secret_of_a_private_item_in_a_portable_text(one, hub):
    one.init("private")
    data = {"mcpServers": {"db": {"command": "x", "env": {"TOKEN": "long-tok-1"}}}}
    one.write(".claude.json", data)
    to_private(one, "claude/.claude.json > mcpServers > db")
    one.write(".claude/rules/client.md", "Use long-tok-1 here.\n")
    one.side().push(yes=True)
    portable = hub.path("me/ai-tools-config")
    assert "Use ${aisync:secret:DB_TOKEN} here." in commit_files(portable)
    assert b"long-tok-1" not in history(portable)


def test_the_note_of_an_item_that_moves_goes_away(one, two, hub):
    """The item goes to the private repository and back, in the order of `aisync push`."""
    place, note = "claude/rules/client.md", Store.open(two.machine).folder / "moved.json"
    server(one, "long-tok-1")
    one.write(".claude/rules/client.md", "Use long-tok-1 here.\n")
    one.side().push(yes=True)
    two.answers = {"hidden": "zq7xk"}
    two.side().pull()
    two.init("private")
    to_private(two, place)
    two.interactive = False
    two.side().push(yes=True)
    two.side(True).push(yes=True)
    two.interactive = True
    two.side().push(yes=True)
    assert not note.exists()
    choose(two, place, SyncClass.SYNC)
    two.side().push(yes=True)
    two.side(True).push(yes=True)
    assert not note.exists()
    for end in ("", "-private"):
        assert b"zq7xk" not in history(hub.path(f"me/ai-tools-config{end}"))


@pytest.fixture
def both(one, two, hub):
    """The second machine has both repositories, and a short value for the secret. The value is
    in one text only, so nothing else tells that it is a secret."""
    server(one, "long-tok-1")
    one.write(".claude/rules/client.md", "Rules\nThe login is long-tok-1 today.\n")
    one.side().push(yes=True)
    two.answers = {"hidden": "zq7xk"}
    two.side().pull()
    two.init("private")
    two.write(".claude/rules/own.md", "Mine\n")
    to_private(two, "claude/rules/own.md")
    two.side(True).push(yes=True)
    return one, two


def push_both(machine) -> None:
    for private in (False, True):
        machine.side(private).push(yes=True)


def assert_safe(hub, *lines: str) -> None:
    for end in ("", "-private"):
        assert b"zq7xk" not in history(hub.path(f"me/ai-tools-config{end}"))
    private = commit_files(hub.path("me/ai-tools-config-private"))
    assert all(line.replace("zq7xk", "${aisync:secret:DB_TOKEN}") in private for line in lines)


def test_a_line_that_moves_to_an_item_that_waits(both, hub):
    """The other repository gets a push, but the item with the line is not in it."""
    _, two = both
    two.write(".claude/rules/client.md", "Rules\n")
    place, line = "claude/rules/new.md", "The login is zq7xk today."
    two.write(".claude/rules/new.md", f"{line}\n")
    choose(two, place, SyncClass.ACCOUNT)
    two.write(".claude/rules/own.md", "Mine\nMore\n")
    push_both(two)
    two.opt_in(place, "personal")
    push_both(two)
    assert_safe(hub, line)


def test_a_line_that_moves_to_an_item_with_a_conflict(both, hub, tmp_path):
    _, two = both
    own = "claude/rules/own.md"
    three = Real(tmp_path / "three", hub)
    three.init()
    three.init("private")
    three.role("personal")
    three.answers = {"hidden": "typed-value"}
    for private in (False, True):
        three.side(private).pull(yes=True)
    three.write(".claude/rules/own.md", "Theirs\n")
    three.side(True).push(yes=True)
    line = "The login is zq7xk today."
    two.write(".claude/rules/client.md", "Rules\n")
    two.write(".claude/rules/own.md", f"Mine\n{line}\n")
    two.write(".claude/rules/new.md", "New\n")
    to_private(two, "claude/rules/new.md")
    two.side().push(yes=True)
    two.answers = {"  > ": "s"}
    two.side(True).pull(yes=True)
    assert (
        own in {a[0] for a in two.side(True).push(yes=True).left} or "changed on both" in two.text
    )
    two.answers = {"  > ": "l"}
    two.side(True).pull(yes=True)
    push_both(two)
    assert_safe(hub, line)


@pytest.mark.parametrize("interactive", [True, False])
def test_a_line_that_moves_to_the_other_repository(both, hub, interactive):
    _, two = both
    note = Store.open(two.machine).folder / "moved.json"
    two.interactive = interactive
    two.write(".claude/rules/client.md", "Rules\n")
    two.side().push(yes=True)
    assert note.exists() and "zq7xk" not in note.read_text()
    two.side(True).push(yes=True)  # it has nothing to push, so the note stays
    two.write(".claude/rules/own.md", "Mine\nThe login is zq7xk today.\n")
    push_both(two)
    assert_safe(hub, "The login is zq7xk today.")
    assert not note.exists()


def test_a_private_file_with_a_new_name(both, hub):
    _, two = both
    (two.home / ".claude/rules/client.md").rename(two.home / ".claude/rules/new.md")
    to_private(two, "claude/rules/new.md")
    push_both(two)
    assert_safe(hub, "The login is zq7xk today.")


def test_a_private_item_that_was_portable_for_some_time(both, hub):
    one, two = both
    place, file = "claude/rules/own.md", ".claude/rules/own.md"
    two.write(".claude/rules/client.md", "Rules\n")
    choose(two, place, SyncClass.SYNC)
    two.side().push(yes=True)  # the private repository keeps its old text
    one.side().pull()
    one.write(file, "Mine\nThe key: long-tok-1.\n")
    choose(one, place, SyncClass.SYNC)
    one.side().push(yes=True)
    two.side().pull()
    assert (two.home / file).read_text() == "Mine\nThe key: zq7xk.\n"
    to_private(two, place)
    push_both(two)
    assert_safe(hub, "The key: zq7xk.")


# A pull takes a value away from its place, and a text that another push sends still has it.


OWN = "claude/rules/own.md"


def assert_no_value(hub, value: str, end: str) -> None:
    assert all(value.encode() not in history(hub.path(name)) for name in hub.repos)
    assert "Use ${aisync:secret:" in commit_files(hub.path(f"me/ai-tools-config{end}"))


def with_servers(machine, choice, **values) -> None:
    data = {name: {"command": "x", "env": {"PASS": value}} for name, value in values.items()}
    machine.write(".claude.json", {"mcpServers": data})
    for name in values:
        choice(machine, f"claude/.claude.json > mcpServers > {name}")


def to_portable(machine, place: str) -> None:
    choose(machine, place, SyncClass.SYNC)


@pytest.mark.parametrize("place", ["private", "machine"])
@pytest.mark.parametrize("interactive", [True, False])
def test_a_replaced_value_in_a_text_of_no_portable_item(one, two, hub, place, interactive):
    with_servers(one, to_portable, db="long-tok-1", web="long-tok-1")
    one.side().push(yes=True)
    two.write(".claude/rules/own.md", "Use long-tok-2 here.\n")
    with_servers(two, to_portable, web="long-tok-2")
    if place == "private":
        two.init("private")
        to_private(two, OWN)
    else:
        choose(two, OWN, SyncClass.MACHINE)
    two.answers = {"  > ": "r", "hidden": "long-tok-3"}
    two.side().pull()
    assert "long-tok-2" not in two.read(".claude.json")
    two.interactive = interactive
    if place == "private":
        push_both(two)
    else:
        choose(two, OWN, SyncClass.SYNC)
        two.side().push(yes=True)
    assert_no_value(hub, "long-tok-2", "-private" if place == "private" else "")


@pytest.mark.parametrize("value", ["long-tok-2", "zq7xk"])
@pytest.mark.parametrize("noted", [True, False])
def test_a_new_value_in_a_private_text_whose_setting_goes_away(one, two, hub, value, noted):
    """With a portable note, the old value is still in use. Both values are secrets then."""
    with_servers(one, to_portable, web="long-tok-1")
    if noted:
        one.write(".claude/rules/note.md", "Use long-tok-1 here.\n")
    one.side().push(yes=True)
    two.answers = {"hidden": "long-tok-1"}
    two.side().pull()
    two.init("private")
    two.write(".claude/rules/own.md", "Use long-tok-1 here.\n")
    to_private(two, OWN)
    push_both(two)
    with_servers(two, to_portable, web=value)
    two.write(".claude/rules/own.md", f"Use {value} here.\n")
    one.write(".claude.json", {"mcpServers": {}})
    one.side().push(yes=True)
    two.side().pull()
    assert value not in two.read(".claude.json")
    push_both(two)
    assert_no_value(hub, value, "-private")


def test_a_value_that_a_private_pull_replaces(one, two, hub):
    one.init("private")
    with_servers(one, to_private, db="long-tok-1", web="long-tok-1")
    push_both(one)
    two.init("private")
    two.write(".claude/rules/own.md", "Use long-tok-2 here.\n")
    with_servers(two, to_private, web="long-tok-2")
    two.answers = {"  > ": "r", "hidden": "long-tok-3"}
    for private in (False, True):
        two.side(private).pull()
    assert "long-tok-2" not in two.read(".claude.json")
    push_both(two)
    assert_no_value(hub, "long-tok-2", "")


def test_a_waiting_name_that_the_other_repository_has(one, two, hub):
    """No push of this machine sent the name, so its value there is a different one."""
    with_servers(one, to_portable, db="long-tok-1")
    for machine in (one, two):
        machine.init("private")
    push_both(one)
    two.answers = {"  > ": "r", "hidden": "long-tok-1"}
    two.side().pull()
    with_servers(two, to_portable, db="long-tok-2")
    one.write(".claude/rules/new.md", "Also long-tok-1 there.\n")
    one.settings(model="opus", env={"DB_PASS_2": "long-other-1"})
    to_private(one, "claude/settings.json > env > DB_PASS_2")
    one.side().push(yes=True)
    two.side().pull()
    assert two.side().secrets.get("DB_PASS_2") == "long-tok-2"
    one.side(True).push(yes=True)
    two.side(True).pull(dry_run=True)
    with_servers(two, to_portable, db="long-tok-3")
    two.write(".claude/rules/own.md", "Use long-tok-2 here.\n")
    to_portable(two, OWN)
    two.side().push(yes=True)
    one.answers = {"  > ": "r", "hidden": "typed-it"}
    one.side().pull()
    assert one.read(".claude/rules/own.md") == "Use typed-it here.\n"
