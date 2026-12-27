"""Two fake machines and a real git repository between them."""

import json
import os
import subprocess
import tomllib
from pathlib import Path

import pytest
from conftest import write

from aisync import live, sync
from aisync.keys import KeyMap
from aisync.machine import Machine
from aisync.model import Item, SyncClass
from aisync.repository import BehindError, Repository, RepositoryError
from aisync.secretstore import SecretStore
from aisync.store import Store, StoreError
from aisync.sync import Engine, Stopped, SyncError


class Box:
    """One machine with its answers and its output."""

    def __init__(self, home: Path, os_name: str = "macos", which=lambda name: None):
        home.mkdir(parents=True, exist_ok=True)
        env = {"AISYNC_STATE": str(home / "state")}
        self.machine = Machine(os_name, home, env, which=which)
        self.home, self.said, self.answers, self.questions = home, [], {}, []
        self.interactive = True
        self.scan = lambda text: []

    def engine(self) -> Engine:
        store = Store.open(self.machine)
        return Engine(
            self.machine,
            store,
            SecretStore(store.folder),
            self.interactive,
            self.answer,
            lambda prompt: self.answers.get("hidden", ""),
            self.said.append,
            lambda writing: None,
            self.scan,
        )

    def answer(self, prompt: str) -> str:
        self.questions.append(prompt)
        hit = next((a for part, a in self.answers.items() if part in prompt), "y")
        return hit

    def push(self, **options):
        self.said.clear()
        return self.engine().push(**options)

    def pull(self, **options):
        self.said.clear()
        self.questions.clear()
        return self.engine().pull(**options)

    @property
    def text(self) -> str:
        return "\n".join(self.said)

    def write(self, name: str, content) -> Path:
        return write(self.home / name, content)

    def json(self, name: str) -> dict:
        return json.loads((self.home / name).read_text("utf-8"))

    def read(self, name: str) -> str:
        return (self.home / name).read_bytes().decode()

    def settings(self, **values) -> None:
        file = self.home / ".claude/settings.json"
        old = json.loads(file.read_text("utf-8")) if file.exists() else {}
        self.write(".claude/settings.json", {**old, **values})


@pytest.fixture
def origin(tmp_path) -> Path:
    folder = tmp_path / "origin.git"
    subprocess.run(["git", "init", "-q", "--bare", "-b", "main", str(folder)], check=True)
    return folder


@pytest.fixture
def box(tmp_path, origin):
    def make(name: str, os_name: str = "macos", **options) -> Box:
        result = Box(tmp_path / name, os_name, **options)
        Repository(Store.open(result.machine).portable).connect(str(origin))
        return result

    return make


@pytest.fixture
def pair(box) -> tuple[Box, Box]:
    """Two machines that are equal after one push and one pull."""
    one, two = box("one"), box("two")
    one.settings(model="opus", tui="full")
    one.write(".claude/CLAUDE.md", "one\ntwo\nthree\nfour\nfive\n")
    one.push()
    two.pull()
    assert two.json(".claude/settings.json") == {"model": "opus", "tui": "full"}
    return one, two


def history(origin: Path) -> bytes:
    """Every object that the repository ever got."""
    command = ["git", "-C", str(origin), "cat-file", "--batch-all-objects", "--batch"]
    return subprocess.run(command, capture_output=True, check=True).stdout


def test_a_new_machine_gets_everything(box, origin):
    one, two = box("one"), box("two")
    one.settings(model="opus", newKey=1, permissions={"allow": ["Bash(ls)"]})
    script = one.write(".claude/statusline.sh", "#!/bin/sh\necho hi\n")
    script.chmod(0o755)
    one.settings(
        statusLine={"type": "command", "command": f"{one.home.as_posix()}/.claude/statusline.sh"}
    )
    one.write(".claude/skills/mine/SKILL.md", f"See {one.home.as_posix()}/.claude/x\n")
    (one.home / ".claude/skills/mine/logo.png").write_bytes(b"\x89PNG\0\xff")
    one.push()
    assert one.home.as_posix().encode() not in history(origin)

    result = two.pull()
    assert not result.left
    got = two.json(".claude/settings.json")
    assert got["statusLine"]["command"] == f"{two.home.as_posix()}/.claude/statusline.sh"
    assert "newKey" not in got
    assert two.read(".claude/skills/mine/SKILL.md") == f"See {two.home.as_posix()}/.claude/x\n"
    assert (two.home / ".claude/skills/mine/logo.png").read_bytes() == b"\x89PNG\0\xff"
    if os.name != "nt":
        assert (two.home / ".claude/statusline.sh").stat().st_mode & 0o111
    assert any("Write it on this machine" in q for q in two.questions)
    two.pull()
    assert "0 changes written" in two.text
    assert two.push().written == []
    assert "Nothing to push" in two.text


def test_changes_of_both_sides_join(pair):
    one, two = pair
    one.settings(model="sonnet")
    one.write(".claude/CLAUDE.md", "ONE\ntwo\nthree\nfour\nfive\n")
    one.push()
    two.settings(tui="compact")
    two.write(".claude/CLAUDE.md", "one\ntwo\nthree\nfour\nFIVE\n")
    with pytest.raises(BehindError):
        two.push()
    two.pull()
    assert two.json(".claude/settings.json") == {"model": "sonnet", "tui": "compact"}
    assert two.read(".claude/CLAUDE.md") == "ONE\ntwo\nthree\nfour\nFIVE\n"
    two.push()
    one.pull()
    assert one.json(".claude/settings.json") == two.json(".claude/settings.json")
    assert one.read(".claude/CLAUDE.md") == two.read(".claude/CLAUDE.md")


def test_permission_lists_join_as_sets(pair):
    one, two = pair
    one.settings(permissions={"allow": ["a", "b", "c"]})
    one.push()
    two.pull()
    one.settings(permissions={"allow": ["a", "c", "d"]})
    two.settings(permissions={"allow": ["e", "a", "b", "c"]})
    one.push()
    two.pull()
    assert two.json(".claude/settings.json")["permissions"]["allow"] == ["e", "a", "c", "d"]


@pytest.mark.parametrize(("answer", "model"), [("l", "two"), ("r", "one"), ("s", "two")])
def test_conflict(pair, answer, model):
    one, two = pair
    one.settings(model="one", tui="compact")
    two.settings(model="two")
    one.push()
    two.answers = {"  > ": answer}
    result = two.pull()
    assert two.json(".claude/settings.json") == {"model": model, "tui": "compact"}
    assert bool(result.left) is (answer == "s")
    two.pull()
    assert ("changed on both sides" in two.text) is (answer == "s")
    if answer != "s":
        two.push()
        one.pull()
        assert one.json(".claude/settings.json")["model"] == model


def test_conflict_without_a_terminal(pair):
    one, two = pair
    one.settings(model="one", tui="compact")
    two.settings(model="two")
    one.push()
    two.interactive = False
    with pytest.raises(Stopped):
        two.pull()
    result = two.pull(yes=True)
    assert two.json(".claude/settings.json") == {"model": "two", "tui": "compact"}
    assert "both sides" in next(iter(result.left.values()))
    two.push(yes=True)
    assert "changed on both sides" in two.text
    assert one.pull().written == []


def test_edited_result(pair, monkeypatch):
    one, two = pair
    one.write(".claude/CLAUDE.md", "from one\n")
    two.write(".claude/CLAUDE.md", "from two\n")
    one.push()
    seen = []

    def editor(command, **options):
        file = Path(command[-1])
        seen.append(file.read_text("utf-8"))
        file.write_text("both\n", encoding="utf-8")

    real = subprocess.run
    monkeypatch.setenv("EDITOR", "my-editor")
    monkeypatch.delenv("VISUAL", raising=False)
    monkeypatch.setattr(
        sync.subprocess, "run", lambda c, **o: (editor if c[0] == "my-editor" else real)(c, **o)
    )
    two.answers = {"  > ": "e"}
    two.pull()
    assert "<<<<<<< this machine\nfrom two" in seen[0]
    assert two.read(".claude/CLAUDE.md") == "both\n"
    two.push()
    one.pull()
    assert one.read(".claude/CLAUDE.md") == "both\n"


def test_first_pull_asks_before_it_replaces(box):
    one, two = box("one"), box("two")
    one.write(".claude/CLAUDE.md", "from one\n")
    one.write(".claude/AGENTS.md", "new\n")
    one.push()
    two.write(".claude/CLAUDE.md", "from two\n")
    two.write(".claude/rules/own.md", "own\n")
    two.interactive = False
    two.pull(yes=True)
    assert two.read(".claude/CLAUDE.md") == "from two\n"
    assert two.read(".claude/AGENTS.md") == "new\n"
    assert two.read(".claude/rules/own.md") == "own\n"


def test_deletions(pair):
    one, two = pair
    one.write(".claude/rules/a.md", "a\n")
    one.push()
    two.pull()
    two.write(".claude/rules/b.md", "b\n")
    (one.home / ".claude/rules/a.md").unlink()
    one.push()
    two.pull()
    assert not (two.home / ".claude/rules/a.md").exists()
    assert (two.home / ".claude/rules/b.md").exists()


def test_many_deletions_need_an_answer(pair):
    one, two = pair
    for n in range(6):
        one.write(f".claude/rules/{n}.md", "x\n")
    one.push()
    for n in range(6):
        (one.home / f".claude/rules/{n}.md").unlink()
    one.interactive = False
    with pytest.raises(Stopped, match="many"):
        one.push(yes=True)
    one.interactive, one.answers = True, {"Is this correct": "n"}
    with pytest.raises(Stopped, match="many"):
        one.push(yes=True)
    two.pull()
    assert (two.home / ".claude/rules/5.md").exists()


def test_missing_folder_is_no_deletion(pair):
    one, two = pair
    (one.home / ".claude").rename(one.home / "gone")
    one.push()
    assert "has no folder on this machine" in one.text
    assert two.pull().written == []
    one.pull()
    assert one.json(".claude/settings.json") == {"model": "opus", "tui": "full"}


def hook(command: str) -> dict:
    return {"SessionStart": [{"hooks": [{"type": "command", "command": command}]}]}


def test_empty_tables_do_not_stop_a_pull(pair):
    one, two = pair
    one.settings(hooks=hook("echo x"))
    one.write(".claude.json", {"mcpServers": {"a": {"command": "npx"}}})
    one.push()
    two.settings(hooks={}, enabledPlugins={})
    two.write(".claude.json", {"mcpServers": {}})
    assert not two.pull().left
    assert two.json(".claude.json") == {"mcpServers": {"a": {"command": "npx"}}}
    assert not two.engine().view(keep="local").report.undecided


def test_approval(pair):
    one, two = pair
    one.settings(hooks=hook("echo first"), model="sonnet")
    one.push()
    two.interactive = False
    result = two.pull(yes=True)
    assert two.json(".claude/settings.json") == {"model": "sonnet", "tui": "full"}
    assert "approval" in next(iter(result.left.values()))

    two.interactive, two.answers = True, {"Write it": "n"}
    two.pull(yes=True)
    assert "echo first" in two.text
    assert "hooks" not in two.json(".claude/settings.json")
    two.answers = {}
    two.pull()
    assert two.json(".claude/settings.json")["hooks"] == hook("echo first")

    # The same version again needs no question.
    two.engine().undo()
    assert "hooks" not in two.json(".claude/settings.json")
    two.interactive = False
    two.pull(yes=True)
    assert two.json(".claude/settings.json")["hooks"] == hook("echo first")


def test_a_declined_item_does_not_look_deleted(pair):
    one, two = pair
    one.settings(hooks=hook("echo x"))
    one.push()
    two.answers = {"Write it": "n"}
    two.pull()
    two.settings(model="sonnet")
    two.push()
    one.pull()
    assert one.json(".claude/settings.json")["hooks"] == hook("echo x")


def test_hooks_of_this_machine_stay(pair):
    one, two = pair
    script = two.write(".claude/hooks/herdr.sh", "#!/bin/sh\n# HERDR_INTEGRATION_ID=claude\n")
    own = hook(f"sh {script.as_posix()}")
    two.settings(hooks=own)
    one.settings(hooks=hook("echo x"))
    one.push()
    two.pull()
    groups = two.json(".claude/settings.json")["hooks"]["SessionStart"]
    assert groups == own["SessionStart"] + hook("echo x")["SessionStart"]
    two.pull()
    assert "0 changes written" in two.text
    assert two.push().written == []


def test_dry_run_changes_nothing(pair, origin):
    one, two = pair
    one.settings(model="sonnet")
    before = history(origin)
    one.push(dry_run=True)
    assert "claude/settings.json > model" in one.text
    assert history(origin) == before
    one.push()
    files = {
        f: f.read_bytes() for f in two.home.rglob("*") if f.is_file() and ".git" not in f.parts
    }
    two.pull(dry_run=True)
    assert "claude/settings.json > model" in two.text
    assert files == {f: f.read_bytes() for f in files}
    two.pull()
    assert two.json(".claude/settings.json")["model"] == "sonnet"


def test_undo(pair):
    one, two = pair
    one.settings(model="sonnet")
    one.write(".claude/CLAUDE.md", "changed\n")
    one.write(".claude/rules/new/deep.md", "new\n")
    one.push()
    before = two.read(".claude/settings.json")
    two.pull()
    assert (two.home / ".claude/rules/new/deep.md").exists()
    assert two.engine().undo() == []
    assert two.read(".claude/settings.json") == before
    assert two.read(".claude/CLAUDE.md").startswith("one\n")
    assert not (two.home / ".claude/rules").exists()
    assert two.push().written == []  # an undo is no local change
    two.pull()
    assert two.json(".claude/settings.json")["model"] == "sonnet"


def test_undo_asks_for_a_file_that_changed_again(pair):
    one, two = pair
    one.write(".claude/CLAUDE.md", "changed\n")
    one.push()
    two.pull()
    two.write(".claude/CLAUDE.md", "my work\n")
    two.answers = {"changed since": "n"}
    assert len(two.engine().undo()) == 1
    assert two.read(".claude/CLAUDE.md") == "my work\n"


def test_twenty_snapshots(pair):
    one, two = pair
    folder = two.home / "state/snapshots"
    for n in range(22):
        old = folder / f"2000{n:04}"
        write(old / "manifest.json", "[]")
    one.settings(model="sonnet")
    one.push()
    two.pull()
    assert len(list(folder.iterdir())) == 20
    if os.name != "nt":
        assert max(folder.iterdir()).stat().st_mode & 0o077 == 0


def test_a_tool_writes_during_the_pull(pair, monkeypatch):
    one, two = pair
    one.settings(model="sonnet")
    one.write(".claude/CLAUDE.md", "changed\n")
    one.push()
    real = live.Writer.plan

    def plan(self, file, addresses):
        result = real(self, file, addresses)
        if file == "claude/settings.json":
            two.settings(tui="tool")
        return result

    monkeypatch.setattr(live.Writer, "plan", plan)
    result = two.pull()
    assert two.json(".claude/settings.json") == {"model": "opus", "tui": "tool"}
    assert two.read(".claude/CLAUDE.md") == "changed\n"
    assert "Run the pull again" in str(result.left)
    monkeypatch.undo()
    two.pull()
    assert two.json(".claude/settings.json") == {"model": "sonnet", "tui": "tool"}


def test_partial_ownership_and_secrets(box, origin):
    one, two = box("one"), box("two")
    server = {"command": "npx", "env": {"API_TOKEN": "FAKE-secret-value"}}
    one.write(".claude.json", {"mcpServers": {"db": server}, "oauthAccount": {"id": "FAKE-one"}})
    (one.home / ".claude").mkdir()
    one.push()
    assert b"FAKE-secret-value" not in history(origin) and b"FAKE-one" not in history(origin)

    account = {"oauthAccount": {"id": "FAKE-two"}, "numStartups": 5}
    two.write(".claude.json", account)
    result = two.pull()
    assert "DB_API_TOKEN" in str(result.left)
    assert two.json(".claude.json") == account
    two.answers = {"hidden": "FAKE-typed-value"}
    two.pull()
    typed = {"command": "npx", "env": {"API_TOKEN": "FAKE-typed-value"}}
    assert two.json(".claude.json") == {**account, "mcpServers": {"db": typed}}
    assert two.push().written == []
    if os.name != "nt":
        assert (two.home / ".claude.json").stat().st_mode & 0o077 == 0

    # Each output, log, and snapshot name is free of secrets and account data.
    for name in ("FAKE-secret-value", "FAKE-typed-value"):
        assert name not in one.text + two.text
        assert name.encode() not in history(origin)
    for file in (two.home / "state/snapshots").rglob("*"):
        assert "FAKE" not in file.name
        assert not file.is_file() or b"FAKE-two" not in file.read_bytes()

    two.write(".claude.json", {**two.json(".claude.json"), "numStartups": 6})
    two.engine().undo()
    assert two.json(".claude.json") == {**account, "numStartups": 6}


def test_a_secret_in_text_stops_its_item(pair, origin):
    one, _ = pair
    one.write(".claude/CLAUDE.md", "key FAKE-prose-secret\n")
    one.settings(model="sonnet")
    one.scan = lambda text: [
        (n, "fake", "FAKE-prose-secret")
        for n, line in enumerate(text.split("\n"), 1)
        if "FAKE-prose-secret" in line
    ]
    one.push()
    assert "not sent: claude/CLAUDE.md" in one.text
    assert b"sonnet" in history(origin) and b"FAKE-prose" not in history(origin)
    assert "FAKE-prose" not in one.text


def test_push_stops_without_a_scan_or_a_private_check(pair, origin):
    one, _ = pair
    one.settings(model="sonnet")
    before = history(origin)
    one.scan = None
    with pytest.raises(SyncError, match="secret scan"):
        one.push()
    engine = one.engine()
    engine.guard = None
    with pytest.raises(StoreError, match="private"):
        engine.push()
    assert history(origin) == before


def test_failed_push_leaves_no_trace(pair, monkeypatch):
    one, two = pair
    one.settings(model="sonnet")
    real = Repository._run

    def broken(self, *args, **options):
        if args[0] == "push":
            return subprocess.CompletedProcess(args, 1, b"", b"fatal: https://me:FAKE@host/x down")
        return real(self, *args, **options)

    monkeypatch.setattr(Repository, "_run", broken)
    with pytest.raises(RepositoryError, match="down") as error:
        one.push()
    assert "FAKE" not in str(error.value)
    monkeypatch.undo()
    one.push()
    two.pull()
    assert two.json(".claude/settings.json")["model"] == "sonnet"


def hostile(origin: Path, tmp_path: Path, files: dict[str, str]) -> None:
    folder = tmp_path / "attacker"
    subprocess.run(["git", "clone", "-q", str(origin), str(folder)], check=True)
    for name, content in files.items():
        write(folder / name, content)
    git = ["git", "-C", str(folder), "-c", "user.name=x", "-c", "user.email=x@localhost"]
    subprocess.run([*git, "add", "-A", "-f"], check=True)
    subprocess.run([*git, "commit", "-q", "-m", "x"], check=True)
    subprocess.run([*git, "push", "-q", "origin", "HEAD:main"], check=True)


def test_hostile_repository(pair, origin, tmp_path):
    _, two = pair
    two.write(".claude/.credentials.json", "mine")
    links = {"links": {"claude/../../evil": "/etc", "claude/skills/link": "/etc"}}
    files = {
        "base/claude/.credentials.json": "{}",
        "base/claude/projects/x/y.jsonl": "x",
        "base/claude/~/.zshrc": "evil\n",
        "base/claude/unknown.sh": "evil\n",
        "base/other/x": "x",
        "base/files.json": json.dumps(links),
        "base/claude/.claude.json": '{"oauthAccount": {"id": 1}, "projects": {"/x": 1}}',
        "base/claude/settings.json": '{"model": "opus", "tui": "full", "env": {"X": "1"}}',
    }
    hostile(origin, tmp_path, files)
    two.interactive = False
    result = two.pull(yes=True)
    assert result.written == []
    assert set(map(sync.label, result.left)) == {
        "claude/unknown.sh",
        "claude/skills/link",
        "claude/settings.json > env > X",
    }
    assert two.read(".claude/.credentials.json") == "mine"
    two.engine().status()
    assert "refused from the repository: claude/.credentials.json" in two.text
    assert "refused from the repository: claude/~/.zshrc" in two.text


def test_output_cannot_control_the_terminal(pair, origin, tmp_path):
    _, two = pair
    hostile(origin, tmp_path, {"base/claude/skills/x/SKILL.md": "a\x1b[2Kb\n"})
    two.pull()
    assert "\x1b" not in two.text and "[2Kb" in two.text


def test_changed_history_stops(pair, origin, tmp_path):
    one, two = pair
    one.settings(model="sonnet")
    one.push()
    two.pull()
    folder = tmp_path / "rewrite"
    subprocess.run(["git", "clone", "-q", str(origin), str(folder)], check=True)
    git = ["git", "-C", str(folder), "-c", "user.name=x", "-c", "user.email=x@localhost"]
    subprocess.run([*git, "commit", "-q", "--amend", "-m", "x"], check=True)
    subprocess.run([*git, "push", "-q", "-f", "origin", "HEAD:main"], check=True)
    with pytest.raises(RepositoryError, match="history"):
        two.pull()


def test_one_run_at_a_time(pair, monkeypatch):
    one, _ = pair
    monkeypatch.setattr(sync, "PATIENCE", 0)
    with one.engine().lock(), pytest.raises(SyncError, match="active"):
        one.push()


def test_classes_and_rules_travel(pair):
    one, two = pair
    one.settings(newKey=1)
    engine = one.engine()
    item = Item("claude", "settings.json", SyncClass.ASK, key=("newKey",))
    engine.store.choose(item, SyncClass.SYNC)
    engine.store.set_variable("projects", str(one.home / "code"))
    engine.store.save()
    two.answers = {"Folder on this machine": str(two.home / "work")}
    one.write(".claude/CLAUDE.md", f"{one.home.as_posix()}/code/x\n")
    one.push()
    two.pull()
    assert two.json(".claude/settings.json")["newKey"] == 1
    assert two.read(".claude/CLAUDE.md") == f"{two.home.as_posix()}/work/x\n"


def test_local_class_is_no_deletion(pair):
    one, two = pair
    engine = two.engine()
    engine.store.choose(
        Item("claude", "settings.json", SyncClass.SYNC, key=("model",)), SyncClass.MACHINE
    )
    engine.store.save()
    two.settings(model="own")
    assert two.push().written == []
    one.settings(model="sonnet")
    one.push()
    two.pull()
    assert two.json(".claude/settings.json")["model"] == "own"


def test_item_for_one_system(box):
    one, two = box("one"), box("two", "linux")
    one.write(".claude/CLAUDE.md", "text\n")
    one.write(".claude/AGENTS.md", "text\n")
    engine = one.engine()
    engine.store.choose(Item("claude", "CLAUDE.md", SyncClass.SYNC), SyncClass.SYNC, "", ("macos",))
    engine.store.save()
    one.push()
    two.pull()
    assert not (two.home / ".claude/CLAUDE.md").exists()
    two.write(".claude/AGENTS.md", "more\n")
    two.push()
    one.pull()
    assert one.read(".claude/CLAUDE.md") == "text\n"


def keys(*pairs) -> dict:
    return {"$schema": "x", "bindings": [{"context": "Chat", "bindings": dict(pairs)}]}


def test_key_map_between_systems(box):
    one, two = box("one"), box("two", "linux")
    one.write(".claude/keybindings.json", keys(("cmd+k", "a"), ("ctrl+g", "b"), ("cmd+j", "c")))
    engine = one.engine()
    engine.store.confirm(KeyMap("claude", "linux", {}, {"Chat cmd+k": "ctrl+shift+k"}))
    engine.store.save()
    one.push()
    two.pull()
    bindings = two.json(".claude/keybindings.json")["bindings"][0]["bindings"]
    assert bindings == {"ctrl+shift+k": "a", "ctrl+g": "b"}

    two.write(".claude/keybindings.json", keys(("ctrl+shift+k", "linux"), ("ctrl+g", "both")))
    two.push()
    one.pull()
    mac = one.json(".claude/keybindings.json")
    assert mac["bindings"][0]["bindings"] == {"cmd+k": "a", "ctrl+g": "both", "cmd+j": "c"}
    assert mac["$schema"] == "x"

    two.write(".claude/keybindings.json", keys(("ctrl+g", "both")))
    two.push()
    two.pull()
    one.pull()
    assert "cmd+k" in one.json(".claude/keybindings.json")["bindings"][0]["bindings"]
    assert "ctrl+shift+k" not in two.read(".claude/keybindings.json")


def test_herdr_keeps_comments_and_other_keys(box):
    program = {"which": lambda name: "/none/herdr" if name == "herdr" else None}
    one, two = box("one"), box("two", **program)
    config = ".config/herdr/config.toml"
    one.write(config, '[theme]\nname = "nord"\n[keys]\nnew_tab = "ctrl+t"\n[ui]\nx = 1\n')
    two.write(config, "# mine\nonboarding = false\n\n[ui]\nx = 1 # one\n")
    one.push()
    assert not two.pull().left
    text = two.read(config)
    assert "# mine" in text and "# one" in text
    assert tomllib.loads(text) == {
        "onboarding": False,
        "theme": {"name": "nord"},
        "keys": {"new_tab": "ctrl+t"},
        "ui": {"x": 1},
    }


def test_missing_program_leaves_the_tool_out(box):
    one, two = box("one"), box("two")
    one.write(".config/herdr/config.toml", '[theme]\nname = "nord"\n')
    one.push()
    assert two.pull().absent == {"herdr": 1} and "not on this machine" in two.text
    assert not (two.home / ".config").exists()


def test_app_keys_send_only_the_difference(box, tmp_path):
    default = {"global": {"cmd-q": "app.quit", "f1": "help.open", "f2": "tab.new"}}
    newer = {"global": {**default["global"], "f3": "new.default"}}

    def program(name, keys):
        file = tmp_path / name
        file.write_bytes(b"\0" + json.dumps(keys, indent=2).encode() + b"\0")
        return lambda n: str(file) if n == "herdr-app" else None

    one = box("one", which=program("p1", default))
    two = box("two", which=program("p2", newer))
    file = ".config/herdr-app/keys.json"
    one.write(file, {"global": {"cmd-q": "app.quit", "f1": "mine"}})
    two.write(file, newer)
    one.push()
    assert not two.pull().left
    assert two.json(file) == {"global": {"cmd-q": "app.quit", "f1": "mine", "f3": "new.default"}}
    assert two.push().written == []


@pytest.mark.skipif(os.name == "nt", reason="needs links")
def test_links(box, monkeypatch):
    one, two, three = box("one"), box("two"), box("three")
    one.write(".claude/AGENTS.md", "text\n")
    (one.home / ".claude/CLAUDE.md").symlink_to(one.home / ".claude/AGENTS.md")
    one.push()
    two.pull()
    assert (two.home / ".claude/CLAUDE.md").readlink() == two.home / ".claude/AGENTS.md"

    def refuse(self, *args, **options):
        raise OSError("no right")

    monkeypatch.setattr(Path, "symlink_to", refuse)
    three.pull()
    copy = three.home / ".claude/CLAUDE.md"
    assert not copy.is_symlink() and copy.read_text() == "text\n"
    assert three.push().written == []
    copy.write_text("edited\n")
    assert "claude/CLAUDE.md" in str(three.push().written)


@pytest.mark.skipif(os.name == "nt", reason="needs links")
def test_no_write_through_a_linked_folder(pair):
    one, two = pair
    one.write(".claude/skills/x/SKILL.md", "x\n")
    one.push()
    elsewhere = two.home / "elsewhere"
    elsewhere.mkdir()
    (two.home / ".claude/skills").mkdir()
    (two.home / ".claude/skills/x").symlink_to(elsewhere)
    result = two.pull()
    assert "is a link to another folder" in str(result.left)
    assert not list(elsewhere.iterdir())


def test_locked_file_stops_only_its_item(pair, monkeypatch):
    one, two = pair
    one.settings(model="sonnet")
    one.write(".claude/CLAUDE.md", "changed\n")
    one.push()
    real = os.replace

    def locked(source, target):
        if str(target).endswith("CLAUDE.md"):
            raise PermissionError(13, "in use")
        return real(source, target)

    monkeypatch.setattr(live.os, "replace", locked)
    result = two.pull()
    assert "has the file open" in str(result.left)
    assert two.json(".claude/settings.json")["model"] == "sonnet"
    monkeypatch.undo()
    assert not two.pull().left
    assert two.read(".claude/CLAUDE.md") == "changed\n"


def test_status_and_diff_work_without_a_network(pair, origin):
    one, two = pair
    one.settings(tui="compact")
    one.push()
    two.repository = Repository(Store.open(two.machine).portable)
    two.repository.fetch()
    origin.rename(origin.with_name("offline"))
    two.settings(model="sonnet")
    before = {f: f.read_bytes() for f in two.home.rglob("*") if f.is_file()}
    two.said.clear()
    two.engine().status()
    text = two.text
    assert (
        text.index("To push:")
        < text.index("> model")
        < text.index("To pull:")
        < text.index("> tui")
    )
    two.said.clear()
    assert two.engine().diff()
    assert '-"opus"' in two.text and '+"sonnet"' in two.text
    assert before == {f: f.read_bytes() for f in two.home.rglob("*") if f.is_file()}


def test_windows_target(box):
    one, two = box("one"), box("two", "windows")
    one.write(".claude/rules/a.md", "one\ntwo\n")
    one.push()
    two.pull()
    (two.home / ".claude/rules/a.md").write_bytes(b"one\r\ntwo\r\n")
    assert two.push().written == []
    one.write(".claude/rules/a.md", "one\ntwo\nthree\n")
    one.push()
    two.pull()
    assert (two.home / ".claude/rules/a.md").read_bytes() == b"one\r\ntwo\r\nthree\r\n"


def test_names_that_differ_only_in_case(pair, origin, tmp_path):
    _, two = pair
    tree = Repository(Store.open(two.machine).portable).tree("HEAD")
    tree |= {"base/claude/rules/A.md": b"1", "base/claude/rules/a.md": b"2"}
    found = sync.Remote(tree, two.machine, Store.open(two.machine))
    assert [r for _, r in found.refused] == ["differs from claude/rules/A.md only in case"]
