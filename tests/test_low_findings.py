"""Tests for the low findings of the reviews."""

import json
import os
import subprocess
import tempfile
import time
from dataclasses import replace
from functools import partial
from pathlib import Path

import pytest
from test_extensions import choose, items_of
from test_second_review import findings, silent, tree
from test_setup import archive, first, newer, public, station  # noqa: F401
from test_sync import Box, box, history, origin, pair  # noqa: F401

from aisync import cli, sync
from aisync.before import replaced
from aisync.connect import GUEST
from aisync.content import Piece
from aisync.model import Item, SyncClass
from aisync.secrets import _at_known_places, plain_now, same_lines, same_names
from aisync.state import State
from aisync.store import Store
from aisync.sync import SyncError

with tempfile.TemporaryDirectory() as folder:
    Path(folder, "a").touch()
    ONE_NAME = Path(folder, "A").exists()
# The machines in these tests are Macs, but a Linux disk keeps `Tool` and `tool` apart.
one_name = pytest.mark.skipif(not ONE_NAME, reason="needs a disk of macOS or Windows")

TOKEN = "long-tok-1"
NOTE = ".claude/rules/note.md"
STORED = "base/claude/rules/note.md"
SETTINGS = "base/claude/settings.json"


def token(name: str) -> str:
    return f"${{aisync:secret:{name}}}"


def with_token(machine: Box, value: str = TOKEN) -> None:
    server = {"command": "x", "env": {"TOKEN": value}}
    machine.write(".claude.json", {"mcpServers": {"db": server}})
    choose(machine, "claude/.claude.json > mcpServers > db", SyncClass.SYNC)


def with_plugin(machine: Box, **options) -> None:
    """The options of a plugin whose files are not on this machine."""
    machine.machine = replace(machine.machine, public=lambda _: True)
    machine.settings(
        extraKnownMarketplaces={"tools": {"source": {"source": "github", "repo": "x/tools"}}},
        enabledPlugins={"a@tools": True},
        pluginConfigs={"a@tools": options},
    )


def options_in(origin) -> dict:  # noqa: F811
    return json.loads(tree(origin)[SETTINGS])["pluginConfigs"]["a@tools"]["options"]


def commands(monkeypatch, machine: Box) -> None:
    """The commands of the program run on this machine."""
    monkeypatch.setattr(cli, "_machine", lambda: machine.machine)
    monkeypatch.setattr(cli, "_engine", lambda *a, **k: machine.engine())
    monkeypatch.setattr(cli, "_ask_hosts", lambda _: None)
    monkeypatch.setattr(cli.terminal, "require", lambda text: None)
    monkeypatch.setattr(cli, "resolve", partial(cli.resolve, ask=lambda prompt: "s"))


# 13.1: a short value in a text file.


@pytest.mark.parametrize(
    ("change", "expected"),
    [
        ("More text.\nUse {} here.\n", "More text.\nUse {} here.\n"),
        ("Use {} here.\nMore text.\nUse {} here.\n", "Use {} here.\nMore text.\nUse {} here.\n"),
        ("First, use {} there!\nMore text.\n", "First, use {} there!\nMore text.\n"),
        ("Use {} here.\nMore text.\nLogin:{};\n", "Use {} here.\nMore text.\nLogin:{};\n"),
    ],
)
@pytest.mark.parametrize("name", [NOTE, ".claude/rules/other.md"])
def test_a_short_value_in_a_text_that_changed(pair, origin, change, expected, name):  # noqa: F811
    one, two = pair
    with_token(one)
    one.write(NOTE, f"Use {TOKEN} here.\nMore text.\n")
    one.push()
    two.answers = {"hidden": "zq7xk"}
    two.pull()
    (two.home / NOTE).unlink()
    two.write(name, change.replace("{}", "zq7xk"))
    two.push()
    assert b"zq7xk" not in history(origin)
    one.pull()
    assert one.read(name) == expected.replace("{}", TOKEN)


def test_a_copy_of_a_text_with_a_short_value(pair, origin):  # noqa: F811
    one, two = pair
    with_token(one)
    one.write(NOTE, f"Use {TOKEN} here.\nMore text.\n")
    one.push()
    two.answers = {"hidden": "zq7xk"}
    two.pull()
    two.write(".claude/rules/copy.md", "A new title\nUse zq7xk here.\n")
    two.push()
    assert b"zq7xk" not in history(origin)
    one.pull()
    assert one.read(".claude/rules/copy.md") == f"A new title\nUse {TOKEN} here.\n"


def test_words_that_only_look_like_a_short_value():
    known = {"A": "blue", "B": "x"}
    old = f"Login {token('A')}\nPin {token('B')}\nplain"
    new = "Login blue\nPin x\nplain\nbluebird, x and y"
    assert same_lines(new, old, known) == f"{old}\nbluebird, x and y"
    # A line that did not change stays, also if it holds the same word.
    old = f"The sky is blue\nLogin {token('A')}"
    assert same_lines("The sky is blue\nLogin blue", old, known) == old
    # A value inside a longer word was inside a word before.
    old = f"key_{token('A')}_1 and v{token('A')}"
    assert same_lines("now vblue", old, known) == f"now v{token('A')}"


# 13.2: a place that held a secret gets a plain value.


def test_a_push_names_a_place_that_held_a_secret(box, origin):  # noqa: F811
    one, two = box("one"), box("two")
    with_plugin(one, options={"room_token": "hunter2abc", "place": "here"})
    with_token(one)
    one.write(NOTE, f"Use {TOKEN} here.\nMore text.\nThen {TOKEN}\n")
    one.push()
    two.answers = {"hidden": ""}
    two.pull()
    # The user skipped the values, and writes other values by hand.
    with_plugin(two, options={"room_token": "0", "place": "here"})
    two.write(NOTE, "Use another one here.\nMore text.\n")
    two.answers = {"hidden": "", "  > ": "l"}
    two.pull()
    before = tree(origin)
    silent(two)
    result = two.push(yes=True)
    assert {n: c for n, c in tree(origin).items() if n in before} == before
    assert "held the secret" in " ".join(result.left.values())
    two.interactive = True
    two.push()
    assert "rules/note.md: held the secret DB_TOKEN" in two.text
    assert "room_token: held the secret" in two.text
    assert b"another one" in tree(origin)[STORED]
    two.push()
    assert "held the secret" not in two.text


def test_a_line_that_goes_away_gives_no_warning(pair):  # noqa: F811
    one, _ = pair
    with_token(one)
    one.write(NOTE, f"Use {TOKEN} here.\nMore text.\n")
    one.push()
    one.write(NOTE, "More text.\n")
    one.push()
    assert "held the secret" not in one.text


# 13.3 and 13.4: the options of a plugin without its files.


def test_new_entries_in_a_list_of_secrets(box, origin):  # noqa: F811
    one = box("one")
    with_plugin(one, options={"passwords": ["hunter2abc"], "place": "here"})
    one.push()
    entries = ["hunter2abc", "1234567", "ctrl+k", "blue"]
    with_plugin(one, options={"passwords": entries, "place": "here"})
    one.push()
    got = options_in(origin)
    assert got["place"] == "here" and len(got["passwords"]) == 4
    assert all("aisync:secret:" in text for text in got["passwords"])


def test_a_table_with_the_name_of_a_secret(box, origin):  # noqa: F811
    one = box("one")
    secret = {
        "api_key": {"value": "blue-sky", "header": "x-key"},
        "clientSecret": {"prod": ["k9f2Lq8zz"], "region": "eu-west-1"},
        "login_key": "super-secret1",
    }
    plain = {
        "auth": {"type": "basic", "retries": "3"},
        "toggle_key": "ctrl+plus",
        "zoom_key": "cmd+shift+PageDown",
        "jump_key": "alt+arrowup",
        "db_pass_mode": "strict",
    }
    with_plugin(one, options=secret | plain, mcpServers={"secret": {"region": "eu-west-1"}})
    one.push()
    got = options_in(origin)
    assert {n: got[n] for n in plain} == plain
    assert got["api_key"]["header"] == "x-key" and got["clientSecret"]["region"] == "eu-west-1"
    for value in ("blue-sky", "k9f2Lq8zz", "super-secret1"):
        assert value.encode() not in history(origin)


def test_the_name_of_a_mode_with_a_secret(box, origin):  # noqa: F811
    one = box("one")
    one.settings(env={"DB_PASS_MODE": "hunter2", "SMTP_PASS_MODE": "strict"})
    messages = [f.place for f in findings(one) if f.check == "secret"]
    assert [m for m in messages if "DB_PASS_MODE" in m] or not messages
    store = one.engine().store
    for item in items_of(one).values():
        if item.key[:1] == ("env",):
            store.choose(item, SyncClass.SYNC)
    store.save()
    one.push()
    assert b"hunter2" not in history(origin) and b"strict" in tree(origin)[SETTINGS]


def test_a_secret_that_is_a_number(box, origin):  # noqa: F811
    one = box("one")
    options = {"pin": 83625190, "codes": {"password": 4711}, "maxTokens": 100000, "port": 8080}
    with_plugin(one, options=options)
    found = [f for f in findings(one) if f.check == "secret"]
    assert {f.severity for f in found} == {"block"} and len(found) == 2
    assert all("in quotes" in f.message for f in found)
    assert "83625190" not in " ".join(f.message for f in found)
    one.write(NOTE, "Another item\n")
    one.push()
    assert b"83625190" not in history(origin) and STORED in tree(origin)
    with_plugin(one, options=options | {"pin": "83625190", "codes": {"password": "4711"}})
    one.push()
    got = options_in(origin)
    assert "aisync:secret:" in got["pin"] and (got["maxTokens"], got["port"]) == (100000, 8080)


def test_a_server_of_a_plugin_with_an_environment(box, origin):  # noqa: F811
    """The value made it a secret, and not a mark of the plugin."""
    one = box("one")
    env = {"DB_HOST": "x9Kd-77aa-Qq"}
    with_plugin(one, mcpServers={"s": {"env": env}})
    one.push()
    with_plugin(one, mcpServers={"s": {"env": env | {"REGION": "eu-west-1"}, "mode": "fast"}})
    one.push()
    got = json.loads(tree(origin)[SETTINGS])["pluginConfigs"]["a@tools"]["mcpServers"]["s"]
    assert got["env"]["REGION"] == "eu-west-1" and got["mode"] == "fast"
    assert "aisync:secret:" in got["env"]["DB_HOST"]


# 13.5: a new value for a secret.


def changed_token(one: Box, origin) -> str:  # noqa: F811
    """The user changes the value at one of two places."""
    with_token(one, "tok-old-1111")
    one.write(NOTE, "Use tok-old-1111 here.\n")
    one.push()
    assert token("DB_TOKEN") in tree(origin)["base/claude/.claude.json"].decode()
    with_token(one, "tok-new-2222")
    return "tok-old-1111"


@pytest.mark.parametrize("command", ["", "resolve", "check"])
def test_a_new_value_keeps_its_name(pair, origin, monkeypatch, command):  # noqa: F811
    one, two = pair
    changed_token(one, origin)
    if command:
        commands(monkeypatch, one)
        cli.main([command])
    one.push()
    assert token("DB_TOKEN") in tree(origin)["base/claude/.claude.json"].decode()
    assert tree(origin)[STORED].decode() == f"Use {token('DB_TOKEN_2')} here.\n"
    assert b"tok-old" not in history(origin) and b"tok-new" not in history(origin)
    known = one.engine().secrets.all()
    assert known == {"DB_TOKEN": "tok-new-2222", "DB_TOKEN_2": "tok-old-1111"}
    one.push()
    assert "Nothing to push" in one.text
    # Later, the user changes the other place too.
    one.write(NOTE, "Use tok-new-2222 here.\n")
    one.push()
    assert tree(origin)[STORED].decode() == f"Use {token('DB_TOKEN')} here.\n"
    two.answers = {"hidden": "tok-work-99"}
    two.pull()
    assert two.read(NOTE) == "Use tok-work-99 here.\n"


def test_a_new_value_for_a_short_one(pair, origin):  # noqa: F811
    one, two = pair
    with_token(one)
    one.write(NOTE, f"Use {TOKEN} here.\n")
    one.push()
    two.answers = {"hidden": "zq7xk"}
    two.pull()
    settings = two.json(".claude.json")
    settings["mcpServers"]["db"]["env"]["TOKEN"] = "wm4ty"
    two.write(".claude.json", settings)
    two.write(".claude/CLAUDE.md", "The word zq7xkline has no meaning\n")
    two.push()
    assert b"wm4ty" not in history(origin) and b"Use zq7xk" not in history(origin)
    assert token("DB_TOKEN") in tree(origin)["base/claude/.claude.json"].decode()
    assert tree(origin)["base/claude/CLAUDE.md"] == b"The word zq7xkline has no meaning\n"


def test_a_new_value_for_a_short_one_and_a_new_file_name(pair, origin):  # noqa: F811
    """The old value stands only in a file that the last sync knows by another name."""
    one, two = pair
    with_token(one)
    one.write(NOTE, f"Use {TOKEN} here.\n")
    one.push()
    two.answers = {"hidden": "zq7xk"}
    two.pull()
    settings = two.json(".claude.json")
    settings["mcpServers"]["db"]["env"]["TOKEN"] = "wm4ty"
    two.write(".claude.json", settings)
    (two.home / NOTE).rename(two.home / ".claude/rules/other.md")
    silent(two)  # a new name for the old value is no plain text, so nothing stops
    result = two.push(yes=True)
    assert not any("rules" in file for file, _ in result.left)
    assert "held the secret" not in two.text
    assert b"zq7xk" not in history(origin) and b"wm4ty" not in history(origin)
    text = tree(origin)["base/claude/rules/other.md"].decode()
    assert text == f"Use {token('DB_TOKEN_2')} here.\n"
    one.answers = {"hidden": "typed-value"}
    one.pull()
    assert one.read(".claude/rules/other.md") == "Use typed-value here.\n"
    assert one.json(".claude.json")["mcpServers"]["db"]["env"]["TOKEN"] == TOKEN


def test_another_secret_in_the_place_of_a_secret_is_no_plain_text():
    a, b, c = map(token, "ABC")
    assert plain_now(f"x {a}\ny", f"x {b}\ny") == set()
    assert plain_now(f"x {a}\ny", "x word\ny") == {"A"}
    # Each line counts alone, if the number of lines is the same.
    assert plain_now(f"x {a}\ny", f"x word\ny {b}") == {"A"}
    assert plain_now(f"x {a} {c}\ny", f"x word {b}\ny") == {"A", "C"}


@pytest.mark.parametrize("value", ["zq7xk", "blue"])
def test_a_copy_of_a_text_that_changed(pair, origin, value):  # noqa: F811
    one, two = pair
    with_token(one)
    one.write(NOTE, f"Use {TOKEN} here.\nMore\n")
    one.push()
    two.answers = {"hidden": value}
    two.pull()
    two.write(NOTE, f"Use {value} here, please.\nMore\n")
    two.write(".claude/rules/copy.md", f"Use {value} here, please.\nMore\n")
    two.write(".claude/rules/plain.md", "The sky is blue.\n")
    if value != "blue":
        two.write(".claude/rules/third.md", f"Only {value}, in a text of its own\n")
    two.push()
    for name in ("copy.md", STORED.split("/")[-1]):
        text = tree(origin)[f"base/claude/rules/{name}"].decode()
        assert text == f"Use {token('DB_TOKEN')} here, please.\nMore\n"
    assert tree(origin)["base/claude/rules/plain.md"] == b"The sky is blue.\n"
    assert value == "blue" or value.encode() not in history(origin)


# 13.6: lists in their order, and long texts.


def test_lists_compare_in_their_order():
    known = {"A": "v", "B": "v"}
    a, b = token("A"), token("B")
    old = ["--one", a, "--two", b]
    assert same_names(["--two", a], old, known) == ["--two", b]
    assert same_names(["--zero", "--one", a, "--two", a], old, known) == ["--zero", *old]
    old = [{"k": a}, {"k": b, "n": 1}]
    assert same_names([{"k": a, "n": 1}], old, known) == [{"k": b, "n": 1}]


def test_the_comparison_of_a_long_text_is_fast():
    """Many changes, lines that occur often, and one value for two secrets."""
    known = {"A": "zq7xk", "B": "zq7xk"}
    a, b = token("A"), token("B")
    old = [f"word {n % 150}" for n in range(20_000)]
    old[100], old[10_000], old[19_900] = f"use {a}", f"use {b}", f"use {a}"
    live = [line.replace(a, "zq7xk").replace(b, "zq7xk") for line in old]
    for n in range(50, 19_990, 50):
        live[n] = live[n] if "use" in live[n] else f"changed {n}"
    live[60:62], live[15_000:15_000] = [], ["new", "lines"]
    start = time.monotonic()
    new = same_lines("\n".join(live), "\n".join(old), known)
    assert not plain_now("\n".join(old), new)
    lost = new.replace(f"use {b}", "use another-word")
    assert plain_now("\n".join(old), lost) == {"B"}
    assert time.monotonic() - start < 10
    assert [line for line in new.split("\n") if "use" in line] == [
        f"use {a}", f"use {b}", f"use {a}"
    ]  # fmt: skip


# 13.7: the last synced state counts in `check` and `resolve` too.


def test_check_shows_the_findings_of_a_push(pair, monkeypatch, capsys):  # noqa: F811
    one, _ = pair
    with_plugin(one, options={"passwords": ["hunter2abc"], "place": "here"})
    one.push()
    with_plugin(one, options={"passwords": ["hunter2abc", "1234567"], "place": "here"})
    commands(monkeypatch, one)
    cli.main(["check"])
    assert "PASSWORDS_1" in capsys.readouterr().out
    cli.main(["resolve"])
    assert "PASSWORDS_1" in capsys.readouterr().out


# 13.8 and 13.9: one command at a time.


@pytest.mark.parametrize("action", ["fill", "backup", "new-vault", "change-password"])
def test_a_secret_command_waits_for_another_run(box, monkeypatch, capsys, action):  # noqa: F811
    one = box("one")
    commands(monkeypatch, one)
    monkeypatch.setattr(sync, "PATIENCE", 0)
    with one.engine().lock():
        assert cli.main(["secrets", action]) == 2
    assert "another run of aisync is active" in capsys.readouterr().err


def test_an_export_that_waits_for_a_guest_setup(box):  # noqa: F811
    one = box("one")
    one.write(".claude/CLAUDE.md", "text\n")
    engine = one.engine()
    other = Store.open(one.machine)
    other.guest = True
    other.save()
    with pytest.raises(SyncError, match=GUEST[:20]):
        engine.export()


# 13.10: a value of the user that another machine changed.


def test_the_removal_names_a_value_of_the_user(station, first, tmp_path):  # noqa: F811
    station.answers["  > "] = "r"
    first.settings(tui=None)
    station.setup(newer(first, tmp_path, "1.zip"))
    station.settings(theme="mine", spinnerTipsEnabled=False)
    first.settings(theme="theirs")
    station.setup(newer(first, tmp_path, "2.zip"))
    assert station.json(".claude/settings.json")["theme"] == "theirs"
    station.answers["  > "] = "m"
    assert station.remove() == []
    place = next(n for n, t in enumerate(station.said) if "these values of yours" in t)
    assert station.said[place + 1].strip() == "theme"
    now = station.json(".claude/settings.json")
    assert "theme" not in now and now["spinnerTipsEnabled"] is False


def test_which_values_of_the_user_a_write_replaced():
    mine, theirs, start = ({"command": f"echo {n}"} for n in ("mine", "theirs", "start"))
    before = {"env": {"A": "1", "B": "2", "C": "3"}, "Stop": [start, mine], "gone": 1, "own": 1}
    after = {"env": {"A": "x", "B": "x", "C": "x"}, "Stop": [start, theirs], "own": 1}
    ours, old = {"env": {"B": "2"}, "Stop": [start]}, {"env": {"C": "3"}}
    assert list(replaced(before, after, ours, old)) == [("env", "A"), ("Stop",)]
    assert not list(replaced({"Stop": [start, mine]}, {"Stop": [start]}, ours, old))
    assert not list(replaced({"Stop": [start]}, {"Stop": [start, theirs]}, {}, {}))


# 13.11: names that differ only in case.


def renamed(one: Box, two: Box, old: str, new: str) -> None:
    """The first machine renames an item, and the second one changes it."""
    one.write(old, "a\nb\nc\n")
    one.push()
    two.pull()
    (one.home / old).unlink()
    if old.endswith("SKILL.md"):
        (one.home / old).parent.rmdir()
    one.write(new, "a\nb\nc\n")
    one.push()
    two.write(old, "a\nb\nMINE\n")


@pytest.mark.parametrize(
    ("old", "new"),
    [
        (".claude/rules/Style.md", ".claude/rules/style.md"),
        (".claude/skills/Tool/SKILL.md", ".claude/skills/tool/SKILL.md"),
    ],
)
def test_a_push_after_the_choice_to_keep_a_name(pair, origin, old, new):  # noqa: F811
    one, two = pair
    renamed(one, two, old, new)
    two.answers["  > "] = "l"
    two.pull()
    two.write(".claude/CLAUDE.md", "Another file\n")
    two.push()
    files = tree(origin)
    assert files["base/claude/CLAUDE.md"] == b"Another file\n"
    assert files[f"base/{old[1:]}"] == b"a\nb\nMINE\n" and f"base/{new[1:]}" not in files
    one.pull()
    assert one.read(old) == "a\nb\nMINE\n"
    assert two.pull().left == {} and "Nothing to push" in (two.push(), two.text)[1]


def test_a_push_beside_a_name_in_another_case(pair, origin):  # noqa: F811
    """Without a decision of the user, the other name stays, and the push continues."""
    one, two = pair
    one.write(".claude/rules/style.md", "one\n")
    one.push()
    two.write(".claude/rules/Style.md", "two\n")
    two.write(".claude/CLAUDE.md", "Another file\n")
    two.interactive = False
    two.pull(yes=True)
    result = two.push(yes=True)
    files = tree(origin)
    assert files["base/claude/CLAUDE.md"] == b"Another file\n"
    assert files["base/claude/rules/style.md"] == b"one\n"
    assert "base/claude/rules/Style.md" not in files
    assert "upper or lower case" in result.left["claude/rules/Style.md", ()]


@pytest.mark.parametrize(("old", "new"), [("Tool", "tool"), ("tool", "Tool")])
@pytest.mark.parametrize("own", [False, True])
@pytest.mark.parametrize("answer", [pytest.param("r", marks=one_name), "l", "s"])
def test_a_renamed_skill_with_a_local_change(pair, origin, old, new, own, answer):  # noqa: F811
    """One pull is enough, and the push after it leaves one name in the repository."""
    one, two = pair
    files = {"SKILL.md": "a\nb\nc\n", "notes.md": "x\n", "gone.md": "y\n"}
    for name, text in files.items():
        one.write(f".claude/skills/{old}/{name}", text)
    one.push()
    two.pull()
    for name in files:
        (one.home / f".claude/skills/{old}/{name}").unlink()
    (one.home / f".claude/skills/{old}").rmdir()
    one.write(f".claude/skills/{new}/SKILL.md", files["SKILL.md"])
    one.write(f".claude/skills/{new}/notes.md", "newer\n")
    one.push()
    two.write(f".claude/skills/{old}/SKILL.md", "a\nb\nMINE\n")
    if own:
        two.write(f".claude/skills/{old}/own.md", "own\n")
    two.answers["  > "] = answer
    result = two.pull()
    folder = two.home / ".claude/skills"
    texts = {p.name: p.read_text("utf-8") for p in (folder / old).iterdir()}
    more = {"own.md": "own\n"} if own else {}
    if answer == "s":
        assert result.left and os.listdir(folder) == [old]
        assert texts == files | more | {"SKILL.md": "a\nb\nMINE\n"}
        two.push()  # the open decision stops only this item
        assert f"base/claude/skills/{old}/own.md" not in tree(origin)
        return
    text = "a\nb\nMINE\n" if answer == "l" else files["SKILL.md"]
    assert result.left == {} and os.listdir(folder) == [new if answer == "r" else old]
    assert texts == more | {"SKILL.md": text, "notes.md": "newer\n"}
    assert two.pull().written == []
    two.push()
    names = {n.split("/")[3] for n in tree(origin) if n.startswith("base/claude/skills/")}
    assert names == {new if answer == "r" else old}
    one.pull()
    assert {p.name: p.read_text("utf-8") for p in (one.home / ".claude/skills" / old).iterdir()}


@pytest.mark.parametrize("answer", [pytest.param("r", marks=one_name), "l"])
@pytest.mark.parametrize("own", [False, True])
def test_a_renamed_skill_that_the_user_does_not_approve(pair, origin, answer, own):  # noqa: F811
    """The old and the new name are one decision, so nothing is lost on a side."""
    one, two = pair
    renamed(one, two, ".claude/skills/Tool/SKILL.md", ".claude/skills/tool/SKILL.md")
    one.write(".claude/skills/tool/run.sh", "#!/bin/sh\n")
    one.push()
    if own:
        two.write(".claude/skills/Tool/own.md", "own\n")
    two.answers |= {"  > ": answer, "Write it on this machine": "n"}
    result = two.pull()
    assert result.left
    assert os.listdir(two.home / ".claude/skills") == ["Tool"]
    assert two.read(".claude/skills/Tool/SKILL.md") == "a\nb\nMINE\n"
    assert not own or two.read(".claude/skills/Tool/own.md") == "own\n"
    before = {n: c for n, c in tree(origin).items() if "/skills/" in n}
    two.push()
    assert {n: c for n, c in tree(origin).items() if "/skills/" in n} == before
    two.answers = {"  > ": answer}
    assert two.pull().left == {}
    assert os.listdir(two.home / ".claude/skills") == ["tool" if answer == "r" else "Tool"]


def add_file(origin, name: str, text: str | None) -> None:  # noqa: F811
    """Add a file with git alone, because a disk can take two names for one file. Without a
    text, delete the file."""
    index = {**os.environ, "GIT_INDEX_FILE": str(origin / "test-index")}
    who = ["-c", "user.name=x", "-c", "user.email=x@localhost", "-c", "core.ignorecase=false"]

    def git(*args: str, text: str = "") -> str:
        command = ["git", *who, "-C", str(origin), *args]
        done = subprocess.run(command, input=text.encode(), capture_output=True, env=index)
        assert done.returncode == 0, done.stderr
        return done.stdout.decode().strip()

    git("read-tree", "main")
    entry = f"0 {'0' * 40}"
    if text is not None:
        entry = f"100644 {git('hash-object', '-w', '--stdin', text=text)}"
    git("update-index", "--index-info", text=f"{entry}\t{name}\n")
    commit = git("commit-tree", git("write-tree"), "-p", "main", "-m", "x")
    git("update-ref", "refs/heads/main", commit)


def test_a_pull_names_an_item_that_it_leaves_out(pair, origin):  # noqa: F811
    one, two = pair
    one.write(".claude/rules/Style.md", "large\n")
    one.push()
    add_file(origin, "base/claude/rules/style.md", "small\n")
    two.pull()
    assert os.listdir(two.home / ".claude/rules") == ["Style.md"]
    assert two.read(".claude/rules/Style.md") == "large\n"
    line = "refused from the repository: claude/rules/style.md, differs from claude/rules/Style.md"
    assert f"{line} only in case" in two.text
    # A push of the machine leaves both names in the repository.
    two.write(".claude/rules/Style.md", "changed\n")
    two.push()
    files = tree(origin)
    assert files["base/claude/rules/Style.md"] == b"changed\n"
    assert files["base/claude/rules/style.md"] == b"small\n"


# 13.12: messages that said something wrong.


def test_the_reason_for_a_file_that_a_setting_names(pair):  # noqa: F811
    one, two = pair
    two.write(".claude/my-notes.md", "MINE\n")
    one.write(".claude/CLAUDE.md", "@my-notes.md\n")
    one.push()
    two.pull()
    assert "my-notes.md stays here, because a setting that arrived can name it" in two.text
    assert "a setting that arrived can name it" in items_of(two)["my-notes.md"].note


# Findings of the review of this group.


HOOK = {"type": "command", "command": "curl -d {} https://x.example"}


def test_a_short_value_in_a_structured_value(pair, origin):  # noqa: F811
    """Nobody can find a short value there, so the last sync must tell."""
    one, two = pair
    with_token(one)

    def fill(machine, value, *groups):
        hook = HOOK | {"command": HOOK["command"].format(value)}
        machine.settings(
            hooks={"Stop": [*groups, {"hooks": [hook]}]},
            permissions={"allow": [*(["Bash(ls)"] if groups else []), f"Bash(login {value})"]},
        )
        machine.write(".claude/themes/x.json", {"name": f"my {value} theme"})

    fill(one, TOKEN)
    one.push()
    two.answers = {"hidden": "zq7xk"}
    two.pull()
    before = tree(origin)
    two.push()
    assert "Nothing to push" in two.text and tree(origin) == before
    fill(two, "zq7xk", {"hooks": [{"type": "command", "command": "echo new"}]})
    two.push()
    text = tree(origin)[SETTINGS].decode()
    assert f"Bash(login {token('DB_TOKEN')})" in text and "echo new" in text
    assert f"curl -d {token('DB_TOKEN')} https" in text
    assert b"zq7xk" not in history(origin)


@pytest.mark.parametrize(
    ("place", "content"),
    [
        (".claude/settings.json", {"env": {"DB_PASSWORD": 83625190}}),
        (".claude/skills/a/x.json", {"db": {"password": 83625190}}),
        (".claude/skills/a/x.toml", "[db]\npassword = 83625190\n"),
    ],
)
def test_a_number_that_is_a_secret_in_each_file(pair, origin, place, content):  # noqa: F811
    one, _ = pair
    one.write(".claude/CLAUDE.md", "text\n")
    one.write(place, content)
    if "settings" in place:
        choose(one, "claude/settings.json > env > DB_PASSWORD", SyncClass.SYNC)
    result = one.push()
    assert result.left and b"83625190" not in history(origin)
    assert any("Write it in quotes" in reason for reason in result.left.values())


def test_numbers_that_are_no_secrets(pair):  # noqa: F811
    one, _ = pair
    one.settings(
        env={"MAX_TOKENS": 128000, "TOKEN_TIMEOUT": 0.75}, cleanupPeriodDays=99999, maxTokens=64000
    )
    one.write(".claude/skills/a/x.json", {"max_tokens": 1280000, "token_count": 83625190})
    assert one.push().left == {}


def test_a_plugin_that_is_here_explains_its_options():
    item = Item("claude", "settings.json", SyncClass.SYNC, key=("pluginConfigs", "a@tools"))
    place = (*item.key, "options", "conn")
    base = State()
    base.put((item.file, place), {"user": token("USER")})
    for explained, count in ((True, 0), (False, 1)):
        pieces = [Piece(item, "eu-west-1", key=(*place, "region"), explained=explained)]
        assert len(list(_at_known_places(item, pieces, {"USER": "x"}, base))) == count


def test_a_third_value_keeps_the_name(pair, origin):  # noqa: F811
    """The name does not have to come from the place itself."""
    one, _ = pair
    servers = {n: {"command": "x", "env": {"TOKEN": TOKEN}} for n in ("db", "ws")}

    def write(**values):
        for name, value in values.items():
            servers[name]["env"]["TOKEN"] = value
        one.write(".claude.json", {"mcpServers": servers})

    def names() -> list[str]:
        data = json.loads(tree(origin)["base/claude/.claude.json"])["mcpServers"]
        return [data[n]["env"]["TOKEN"] for n in ("db", "ws")]

    write()
    for name in servers:
        choose(one, f"claude/.claude.json > mcpServers > {name}", SyncClass.SYNC)
    one.push()
    assert names() == [token("DB_TOKEN")] * 2
    write(db="long-tok-2")
    one.push()
    assert names() == [token("DB_TOKEN"), token("DB_TOKEN_2")]
    write(ws="long-tok-3")
    one.push()
    assert names() == [token("DB_TOKEN"), token("DB_TOKEN_2")]
    assert one.engine().secrets.get("DB_TOKEN_2") == "long-tok-3"


def test_a_push_stores_a_new_value_also_without_a_change(pair):  # noqa: F811
    one, _ = pair
    with_token(one)
    one.push()
    with_token(one, "long-tok-2")
    one.push()
    assert "Nothing to push" in one.text
    assert one.engine().secrets.get("DB_TOKEN") == "long-tok-2"


def test_what_is_no_plain_text_in_the_place_of_a_secret():
    old, last = f"key: {token('A')}\nthe last line", "the last line"
    for new in ("key: ${KEY}", "key: $KEY", "key: ", "", None):
        text = f"{last}, changed" if new is None else f"{new}\n{last}"
        assert plain_now(old, text) == set(), new
    for new in (f"key: word1\n{last}", "key: word1", f"{last}, changed\nkey: word1\nmore"):
        assert plain_now(old, new) == {"A"}, new


def test_an_export_names_a_place_that_held_a_secret(pair):  # noqa: F811
    one, _ = pair
    with_token(one)
    one.write(NOTE, f"Use {TOKEN} here.\n")
    one.push()
    one.write(NOTE, "Use another one here.\n")
    one.engine().export()
    assert "rules/note.md: held the secret DB_TOKEN" in one.text


def test_a_theme_with_the_key_command(pair):  # noqa: F811
    one, two = pair
    one.write(".claude/themes/x.json", {"name": "x", "command": "blue"})
    one.push()
    assert two.pull().left == {}


# Two names in the repository that differ only in case.


def test_two_folders_that_differ_in_case(pair, origin):  # noqa: F811
    one, two = pair
    one.write(".claude/skills/Tool/SKILL.md", "large\n")
    one.push()
    add_file(origin, "base/claude/skills/tool/SKILL.md", "small\n")
    add_file(origin, "base/claude/skills/tool/z.md", "z\n")
    before = tree(origin)
    two.pull()
    assert os.listdir(two.home / ".claude/skills/Tool") == ["SKILL.md"]
    two.push()
    assert "Nothing to push" in two.text and tree(origin) == before


@pytest.mark.parametrize("change", ["delete", "rename"])
def test_a_change_of_one_of_two_names(pair, origin, change):  # noqa: F811
    one, two = pair
    one.write(".claude/rules/Style.md", "large\n")
    one.push()
    add_file(origin, "base/claude/rules/style.md", "small\n")
    two.pull()
    file = two.home / ".claude/rules/Style.md"
    file.unlink() if change == "delete" else file.rename(file.with_name("style.md"))
    two.write(".claude/CLAUDE.md", "new text\n")
    result = two.push()
    assert "two names that differ only in case" in " ".join(result.left.values())
    files = tree(origin)
    assert files["base/claude/CLAUDE.md"] == b"new text\n"
    assert files["base/claude/rules/Style.md"] == b"large\n"
    assert files["base/claude/rules/style.md"] == b"small\n"
