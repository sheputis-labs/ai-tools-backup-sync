"""Tests for the findings of the safety review of group 13."""

import json
import os

import pytest
from test_extensions import choose
from test_low_findings import NOTE, SETTINGS, STORED, TOKEN, add_file, token, with_token
from test_second_review import silent, tree
from test_sync import box, history, origin, pair  # noqa: F401

from aisync.model import SyncClass
from aisync.repository import BehindError, Repository
from aisync.secrets import plain_now, same_lines

THEME = {"name": "n", "base": "dark", "overrides": {"a": "red", "b": "blue"}}
SHORT = "zq7xk"


def with_value(two, value: str) -> None:
    servers = two.json(".claude.json")["mcpServers"]
    servers["db"]["env"]["TOKEN"] = value
    two.write(".claude.json", {"mcpServers": servers})


@pytest.fixture
def short(pair):  # noqa: F811
    """The second machine has a short value for the secret of the first one."""
    one, two = pair
    with_token(one)
    one.write(NOTE, f"Use {TOKEN} here.\nMore text.\n")
    one.push()
    two.answers = {"hidden": SHORT}
    two.pull()
    two.answers = {}
    return one, two


# 1 and 3: one side deletes a table, and the other side changes it.


@pytest.mark.parametrize("new", ["", ".claude/themes/nord.json"])
@pytest.mark.parametrize("answer", ["l", "r", "", None])
@pytest.mark.parametrize("change", [{"a": "MINE"}, {"c": "x"}])
def test_a_theme_that_the_other_machine_deletes(pair, origin, new, answer, change):  # noqa: F811
    one, two = pair
    old = ".claude/themes/Nord.json"
    one.write(old, THEME)
    one.push()
    two.pull()
    (one.home / old).unlink()
    if new:
        one.write(new, THEME)
    one.push()
    mine = THEME | {"overrides": THEME["overrides"] | change}
    two.write(old, mine)
    two.answers = {"  > ": answer or "s"}
    if answer is None:
        silent(two)
    two.pull(yes=answer is None)
    files = [f.name for f in (two.home / ".claude").glob("themes/*")]
    if answer == "r":
        assert files == ([new.split("/")[-1]] if new else [])
        return
    assert files == ["Nord.json"] and two.json(old) == mine
    two.push()
    stored = {n: json.loads(c) for n, c in tree(origin).items() if "/themes/" in n}
    if answer == "l":
        assert stored == {"base/claude/themes/Nord.json": mine}
    else:
        assert stored == ({"base/claude/themes/nord.json": THEME} if new else {})


def test_a_server_that_the_other_machine_deletes(pair):  # noqa: F811
    one, two = pair
    with_token(one)
    one.push()
    two.answers = {"hidden": SHORT}
    two.pull()
    one.write(".claude.json", {"mcpServers": {}})
    one.push()
    servers = two.json(".claude.json")["mcpServers"]
    servers["db"]["env"]["MODE"] = "fast"
    two.write(".claude.json", {"mcpServers": servers})
    two.answers = {"  > ": "l"}
    two.pull()
    assert two.json(".claude.json")["mcpServers"] == servers


def test_two_changes_in_one_table_of_settings(pair):  # noqa: F811
    """Variables are items of their own, so this is no conflict."""
    one, two = pair
    one.settings(env={"A_MODE": "1"})
    choose(one, "claude/settings.json > env > A_MODE", SyncClass.SYNC)
    one.push()
    two.pull()
    one.write(".claude/settings.json", {"model": "opus", "tui": "full"})
    one.push()
    two.settings(env={"A_MODE": "1", "MINE": "2"})
    assert two.pull().left == {}
    assert two.json(".claude/settings.json")["env"] == {"MINE": "2"}


# 2: a push stops after it stored the new names.


@pytest.mark.parametrize("name", ["note.md", "other.md"])
@pytest.mark.parametrize("quiet", [False, True])
def test_a_new_value_and_a_push_that_stops(short, origin, monkeypatch, name, quiet):  # noqa: F811
    _, two = short
    with_value(two, "wm4ty")
    (two.home / NOTE).rename(two.home / f".claude/rules/{name}")
    with monkeypatch.context() as patch:

        def behind(*_):
            raise BehindError

        patch.setattr(Repository, "publish", behind)
        with pytest.raises(BehindError):
            two.push()
    if quiet:
        silent(two)
    two.pull()
    two.push(yes=True)
    if name != "note.md":
        text = tree(origin)[f"base/claude/rules/{name}"].decode()
        assert text == f"Use {token('DB_TOKEN_2')} here.\nMore text.\n"
    assert SHORT.encode() not in history(origin) and b"wm4ty" not in history(origin)


# 6: a new name is free on this machine, but the repository has it.


def test_a_new_name_that_the_repository_has(pair, origin):  # noqa: F811
    one, two = pair
    with_token(one)
    one.write(NOTE, f"Use {TOKEN} here.\n")
    one.push()
    two.answers = {"hidden": "long-tok-2"}
    two.pull()
    one.settings(env={"DB_TOKEN": "long-tok-3"})
    choose(one, "claude/settings.json > env > DB_TOKEN", SyncClass.SYNC)
    one.push()
    assert json.loads(tree(origin)[SETTINGS])["env"]["DB_TOKEN"] == token("DB_TOKEN_2")
    with_value(two, "long-tok-4")
    two.answers = {"hidden": "long-tok-5"}
    two.pull()
    assert two.json(".claude/settings.json")["env"]["DB_TOKEN"] == "long-tok-5"
    two.push()
    assert tree(origin)[STORED].decode() == f"Use {token('DB_TOKEN_3')} here.\n"
    one.answers = {"hidden": "typed-it"}
    one.pull()
    assert one.read(NOTE) == "Use typed-it here.\n"
    assert one.json(".claude/settings.json")["env"]["DB_TOKEN"] == "long-tok-3"


def test_the_same_server_on_two_machines_has_one_name(pair, origin):  # noqa: F811
    """The first sync of a machine that has the item already."""
    one, two = pair
    with_token(one)
    one.push()
    with_token(two, "long-tok-2")
    assert two.pull().left == {}
    two.push()
    data = json.loads(tree(origin)["base/claude/.claude.json"])
    assert data["mcpServers"]["db"]["env"]["TOKEN"] == token("DB_TOKEN")
    assert two.json(".claude.json")["mcpServers"]["db"]["env"]["TOKEN"] == "long-tok-2"


# 7: a plain word in the line of a short secret becomes a secret.


def test_a_line_that_gets_a_second_secret(short, origin):  # noqa: F811
    one, two = short
    one.write(NOTE, f"Use {TOKEN} with postgres99x\n")
    one.push()
    two.pull()
    assert two.read(NOTE) == f"Use {SHORT} with postgres99x\n"
    servers = two.json(".claude.json")["mcpServers"]
    servers["pg"] = {"command": "x", "env": {"PASSWORD": "postgres99x"}}
    two.write(".claude.json", {"mcpServers": servers})
    choose(two, "claude/.claude.json > mcpServers > pg", SyncClass.SYNC)
    two.push()
    text = tree(origin)[STORED].decode()
    assert text == f"Use {token('DB_TOKEN')} with {token('PG_PASSWORD')}\n"


# 8: the check for plain text.


def test_plain_text_near_other_changes():
    a, b = token("A"), token("B")
    assert plain_now(f"a {a}\nb {b}", f"a {b}\nb word") == {"B"}
    assert plain_now(f"login: {a}\nx\ny\nz", "x\ny\nz\nlogin: word") == {"A"}
    assert plain_now(f"login: {a}\nx", f"login: word\nx\nand {a} here") == {"A"}
    assert plain_now(f"login: {a}\nx", f"x\nlogin: {a}\nmore") == set()


def test_plain_text_in_a_file_with_a_new_name(short, origin):  # noqa: F811
    _, two = short
    silent(two)
    (two.home / NOTE).unlink()
    two.write(".claude/rules/other.md", "Use new-words here.\nMore text.\n")
    result = two.push(yes=True)
    assert "held the secret DB_TOKEN" in " ".join(result.left.values())
    assert b"new-words" not in history(origin)


# 13: names in another case inside a skill, and two secrets with one value.


def test_two_files_of_one_skill_that_differ_in_case(pair, origin):  # noqa: F811
    one, two = pair
    one.write(".claude/skills/a/SKILL.md", "a\n")
    one.push()
    two.pull()
    one.write(".claude/skills/a/Notes.md", "one\n")
    one.push()
    two.write(".claude/skills/a/notes.md", "two\n")
    two.write(".claude/CLAUDE.md", "new text\n")
    two.pull()
    result = two.push()
    assert "in upper or lower case" in " ".join(result.left.values())
    files = tree(origin)
    assert files["base/claude/CLAUDE.md"] == b"new text\n"
    assert files["base/claude/skills/a/Notes.md"] == b"one\n"
    assert "base/claude/skills/a/notes.md" not in files


@pytest.mark.parametrize("answer", ["l", "r", "s"])
def test_a_file_of_a_skill_with_a_new_name(pair, origin, answer):  # noqa: F811
    one, two = pair
    folder = ".claude/skills/a/"
    for name in ("SKILL.md", "Notes.md", "More.md"):
        one.write(folder + name, f"{name}\ntext\n")
    one.push()
    two.pull()
    for name in ("Notes.md", "More.md"):
        (one.home / folder / name).rename(one.home / folder / name.lower())
    one.push()
    two.write(folder + "Notes.md", "Notes.md\nMINE\n")
    two.answers = {"  > ": answer}
    result = two.pull()
    names = sorted(os.listdir(two.home / folder))
    if answer == "s":
        assert result.left and names == ["More.md", "Notes.md", "SKILL.md"]
        assert two.read(folder + "Notes.md") == "Notes.md\nMINE\n"
        return
    mine = "Notes.md" if answer == "l" else "notes.md"
    assert result.left == {} and names == sorted(["SKILL.md", "more.md", mine])
    two.answers = {}
    assert two.pull().written == [] and two.questions == []
    two.push()
    stored = {n.split("/")[-1] for n in tree(origin) if "/skills/a/" in n}
    assert stored == {"SKILL.md", "more.md", mine}
    text = tree(origin)[f"base/claude/skills/a/{mine}"]
    assert text == (b"Notes.md\nMINE\n" if answer == "l" else b"Notes.md\ntext\n")


def test_a_changed_line_with_one_of_two_equal_values():
    known = {"DB": SHORT, "API": SHORT}
    old = f"db: {token('DB')}\napi: {token('API')}\nend"
    new = f"db: {SHORT}\napi: {SHORT}, for all\nend"
    assert same_lines(new, old, known) == f"db: {token('DB')}\napi: {token('API')}, for all\nend"


def test_a_second_name_from_linux_stays(pair, origin):  # noqa: F811
    one, two = pair
    one.write(".claude/skills/Tool/SKILL.md", "large\n")
    one.push()
    add_file(origin, "base/claude/skills/tool/SKILL.md", "small\n")
    before = tree(origin)
    two.pull()
    folder = two.home / ".claude/skills/Tool"
    folder.rename(folder.with_name("tool"))
    silent(two)
    result = two.push(yes=True)
    assert result.left and tree(origin) == before
