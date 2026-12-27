import json
import tomllib
from dataclasses import replace

import pytest
from conftest import write

from aisync.analysis import analyze
from aisync.inventory import collect
from aisync.keys import KeyMap, map_data, parse_keys, problems, propose, read_bindings
from aisync.machine import Machine
from aisync.model import SyncClass
from aisync.resolve import resolve
from aisync.shipped import apply_difference, key_difference
from aisync.store import Store

DEFAULT = {
    "global": {"cmd-q": "app.quit", "cmd-t": "tab.new", "ctrl-1": "space.select:1"},
    "terminal": {"cmd-v": "terminal.paste", "ctrl-v": "terminal.paste_image"},
}
APP = {
    "global": {
        "cmd-1": "tab.select:1",
        "ctrl-1": "space.select:1",
        "cmd-d": "pane.split:right",
        "cmd--": "app.zoom_out",
        "cmd-shift-]": "tab.next",
    },
    "terminal": {"cmd-v": "terminal.paste", "ctrl-v": "terminal.paste_image"},
}
CTRL = KeyMap("herdr-app", "windows", {"cmd": "ctrl"})


def kinds(data, tool, target, keymap=None):
    return [p.kind for p in problems(read_bindings(tool, data), target, keymap)]


@pytest.mark.parametrize(
    ("text", "tool", "expected"),
    [
        ("Cmd+Shift+K", "claude", "shift+cmd+k"),
        ("option+x", "claude", "alt+x"),
        ("ctrl++", "claude", "ctrl++"),
        ("cmd--", "herdr-app", "cmd+-"),
        ("-", "herdr", "-"),
        ("prefix+minus", "herdr", "prefix+-"),
        ("prefix+ctrl+esc", "herdr", "prefix+ctrl+escape"),
    ],
)
def test_common_form(text, tool, expected):
    assert " ".join(c.text() for c in parse_keys(text, tool)) == expected


def test_readers():
    claude = {
        "bindings": [
            {"context": "Chat", "bindings": {"ctrl+k ctrl+s": "chat:x", "ctrl+u": None}},
        ]
    }
    found = read_bindings("claude", claude)
    assert [(b.section, len(b.chords), b.action) for b in found] == [("Chat", 2, "chat:x")]
    text = """
[keys]
prefix = "ctrl+b"
new_tab = ["prefix+c", "cmd+t"]
last_pane = ""
navigate_pane_left = "h"
[keys.indexed]
tabs = "ctrl"
[[keys.command]]
key = "prefix+alt+g"
command = "lazygit"
"""
    found = read_bindings("herdr", tomllib.loads(text))
    raws = [b.raw for b in found]
    assert raws == ["ctrl+b", "prefix+c", "cmd+t", "h", "ctrl+1..9", "prefix+alt+g"]


def test_plain_change_from_cmd_to_ctrl():
    found = problems(read_bindings("herdr-app", APP), "windows", CTRL)
    collisions = [p for p in found if p.kind == "collision"]
    assert len(collisions) == 2
    assert all(p.blocks for p in collisions)
    assert "cmd-1" in collisions[0].message and "ctrl-1" in collisions[0].message
    control = [p.message for p in found if p.kind == "control"]
    assert control == [
        "cmd-d (pane.split:right) becomes ctrl+d, which ends the input of terminal programs"
    ]


def test_without_a_map_only_cmd_is_a_problem():
    assert kinds(APP, "herdr-app", "windows") == ["cmd"]
    assert kinds(APP, "herdr-app", "macos") == []


@pytest.mark.parametrize("target", ["windows", "linux"])
def test_the_proposed_map_has_no_problem(target):
    bindings = read_bindings("herdr-app", APP)
    keymap = propose(bindings, target)
    assert problems(bindings, target, keymap) == []
    assert keymap.keys["global cmd-d"] == "ctrl-shift-d"
    assert keymap.keys["global cmd-1"]


def test_system_keys_altgr_and_claude_keys():
    def one(key):
        return {"bindings": [{"context": "Chat", "bindings": {key: "chat:x"}}]}

    assert kinds(one("ctrl+alt+e"), "claude", "windows") == ["altgr"]
    assert kinds(one("ctrl+alt+e"), "claude", "wsl") == ["altgr"]
    assert kinds(one("ctrl+alt+t"), "claude", "linux") == ["reserved"]
    assert kinds(one("ctrl+c"), "claude", "macos") == ["reserved"]
    assert kinds(one("ctrl+up"), "claude", "macos") == ["reserved"]
    assert kinds(one("ctrl+g"), "claude", "windows") == []


def test_ranges_collide():
    data = {"keys": {"switch_tab": "cmd+1..9", "new_tab": "ctrl+3"}}
    assert "collision" in kinds(data, "herdr", "linux", KeyMap("herdr", "linux", {"cmd": "ctrl"}))


def test_map_data():
    result, skipped = map_data("herdr-app", APP, "linux", None)
    assert result["terminal"] == {"ctrl-v": "terminal.paste_image"}
    assert "global cmd-d" in skipped
    keymap = propose(read_bindings("herdr-app", APP), "linux")
    result, skipped = map_data("herdr-app", APP, "linux", keymap)
    assert not skipped and result["global"]["ctrl-shift-d"] == "pane.split:right"
    assert map_data("herdr-app", APP, "macos", None) == (APP, [])

    claude = {"$schema": "x", "bindings": [{"context": "Chat", "bindings": {"cmd+k": "a"}}]}
    new = KeyMap("claude", "linux", {}, {"Chat cmd+k": "ctrl+shift+k"})
    result, _ = map_data("claude", claude, "linux", new)
    expected = [{"context": "Chat", "bindings": {"ctrl+shift+k": "a"}}]
    assert result == {"$schema": "x", "bindings": expected}

    herdr = {
        "keys": {"a": ["cmd+x", "f1"], "indexed": {"tabs": "ctrl"}, "command": [{"key": "f2"}]}
    }
    result, skipped = map_data("herdr", herdr, "linux", None)
    assert result == {
        "keys": {"a": ["f1"], "indexed": {"tabs": "ctrl"}, "command": [{"key": "f2"}]}
    }
    assert skipped == ["keys cmd+x"]


def test_difference_from_the_defaults():
    live = json.loads(json.dumps(DEFAULT))
    live["global"]["cmd-t"] = "space.new"
    del live["global"]["cmd-q"]
    live["mod:x"] = {"f5": "x.go"}
    change = key_difference(DEFAULT, live)
    assert change == {
        "set": {"global": {"cmd-t": "space.new"}, "mod:x": {"f5": "x.go"}},
        "remove": {"global": ["cmd-q"]},
    }
    assert apply_difference(DEFAULT, change) == live
    newer = {"global": {"f9": "new.default"}}
    assert apply_difference(newer, change)["global"] == {"f9": "new.default", "cmd-t": "space.new"}


@pytest.fixture
def app(mac, tmp_path) -> Machine:
    """A machine with a fake Herdr program that holds its default files."""
    old = {"global": {"cmd-q": "app.quit"}}
    theme = '{"background": "#000000", "foreground": "#ffffff"}'
    program = tmp_path / "herdr-app"
    texts = [json.dumps(old), json.dumps(DEFAULT, indent=2), '{"global": broken', theme]
    program.write_bytes(b"\x00\xff" + b"\x00".join(t.encode() for t in texts) + b"\x00")
    folder = mac.home / ".config/herdr-app"
    write(folder / "themes/shipped.json", theme)
    write(folder / "themes/mine.json", theme.replace("#000000", "#111111"))
    write(folder / "layouts/main.json", theme)
    write(folder / "keys.json", DEFAULT)
    return replace(mac, which=lambda name: str(program) if name == "herdr-app" else None)


def app_classes(machine):
    return {i.path: i.cls for i in collect(machine)["herdr-app"]}


def test_untouched_files_do_not_sync(app):
    found = app_classes(app)
    assert found["keys.json"] is found["themes/shipped.json"] is SyncClass.NEVER
    assert found["layouts/main.json"] is SyncClass.NEVER
    assert found["themes/mine.json"] is SyncClass.SYNC


def test_changed_keys_need_a_map_and_get_one(app):
    keys = json.loads(json.dumps(DEFAULT))
    keys["global"]["cmd-d"] = "pane.split:right"
    write(app.home / ".config/herdr-app/keys.json", keys)
    assert app_classes(app)["keys.json"] is SyncClass.SYNC
    store = Store.open(app)
    found = [f for f in analyze(app, store).findings if f.check == "keys"]
    assert [f.targets for f in found] == [("linux",), ("windows",)]
    assert "1 binding with Cmd" in found[0].message

    said = []

    def ask(prompt):
        if "Use this map" in prompt:
            return "y"
        question = next(s for s in reversed(said) if s.startswith("\n"))
        return "p" if "keys.json" in question else "s"

    report = resolve(app, store, ask, said.append)
    assert not [f for f in report.findings if f.check == "keys"]
    maps = Store.open(app).shared.keymaps
    assert {m.system for m in maps} == {"linux", "windows"}
    assert maps[0].keys == {"global cmd-d": "ctrl-shift-d"}

    keys["global"]["cmd-e"] = "tab.close"
    write(app.home / ".config/herdr-app/keys.json", keys)
    assert [f for f in analyze(app, Store.open(app)).findings if f.check == "keys"]
