"""Skills, plugins, self-made mods, and styling."""

import json
import os
import struct
import subprocess
from dataclasses import replace
from datetime import date, timedelta
from pathlib import Path

import pytest
from test_sync import Box, box, history, origin  # noqa: F401

from aisync import cli, extensions, fonts, visibility
from aisync.analysis import analyze
from aisync.content import files_of
from aisync.inventory import collect
from aisync.machine import current_os
from aisync.model import Item, SyncClass
from aisync.shell import file_programs, front_matter_needs, script_programs
from aisync.store import Store
from aisync.visibility import PublicList, address

MOD = ".claude/dev-mods/session-1/my-mod"
MANAGED = ".claude/aisync-plugins"
GITHUB = {"source": {"source": "github", "repo": "someone/tools"}}


@pytest.fixture
def two(box) -> tuple[Box, Box]:  # noqa: F811
    return box("one"), box("two")


def add_mod(machine: Box, folder: str = MOD, name: str = "my-mod") -> None:
    machine.write(f"{folder}/.claude-plugin/plugin.json", {"name": name})
    machine.write(f"{folder}/hooks/register.js", "export function register(on) {}\n")


def items_of(machine: Box, tool: str = "claude") -> dict[str, Item]:
    store = Store.open(machine.machine)
    return {
        i.place.removeprefix(tool + "/"): i for i in store.apply(collect(machine.machine)[tool])
    }


def findings(machine: Box) -> dict[str, str]:
    report = analyze(machine.machine, Store.open(machine.machine), scan=lambda text: [])
    return {f.message: f.severity.value for f in report.findings}


def choose(machine: Box, place: str, cls: SyncClass) -> None:
    store = Store.open(machine.machine)
    store.choose(cli._find(machine.machine, store, place), cls)
    store.save()


# Skills.


def test_two_skills_with_one_name_do_not_mix(two):
    one, other = two
    one.write(".claude/skills/x/SKILL.md", "ONE\n")
    one.write(".claude/skills/x/run.sh", "#!/bin/sh\n")
    one.push()
    other.write(".claude/skills/x/SKILL.md", "TWO\n")
    other.write(".claude/skills/x/own.md", "own\n")
    names = lambda: sorted(p.name for p in (other.home / ".claude/skills/x").iterdir())  # noqa: E731

    other.interactive = False
    result = other.pull(yes=True)
    assert names() == ["SKILL.md", "own.md"] and other.read(".claude/skills/x/SKILL.md") == "TWO\n"
    assert "another one has this name" in str(result.left)
    other.push(yes=True)
    assert "changed on both sides" in other.text

    other.interactive = True
    other.answers = {"  > ": "s"}
    assert "not decided" in str(other.pull().left)
    other.answers = {"  > ": "r"}
    other.pull()
    assert names() == ["SKILL.md", "run.sh"] and other.read(".claude/skills/x/SKILL.md") == "ONE\n"
    other.answers = {}
    other.engine().undo()
    assert names() == ["SKILL.md", "own.md"]

    other.answers = {"  > ": "l"}
    other.pull()
    other.push()
    one.pull()
    assert one.read(".claude/skills/x/SKILL.md") == "TWO\n"
    assert not (one.home / ".claude/skills/x/run.sh").exists()


def test_a_skill_with_one_more_file_is_no_conflict(two):
    one, other = two
    one.write(".claude/skills/x/SKILL.md", "SAME\n")
    one.write(".claude/skills/x/more.md", "more\n")
    one.push()
    other.write(".claude/skills/x/SKILL.md", "SAME\n")
    other.pull()
    assert other.read(".claude/skills/x/more.md") == "more\n"
    assert "  > " not in other.questions


def test_requirements_of_a_skill(two):
    one, other = two
    front = "---\nname: x\nallowed-tools: Bash(ffmpeg:*), Bash(ls:*), mcp__my_db__query\n---\n"
    one.write(".claude/skills/x/SKILL.md", front)
    one.write(".claude/skills/x/scripts/a.py", 'import os\nsubprocess.run(["sox", "-x"])\n')
    one.write(".claude.json", {"mcpServers": {"my.db": {"command": "db-server"}}})
    found = findings(one)
    assert "names the MCP server my_db" not in str(found)
    assert any("ffmpeg" in text for text in found) and any("sox" in text for text in found)
    choose(one, "claude/.claude.json > mcpServers > my.db", SyncClass.ACCOUNT)
    assert found.keys() != findings(one).keys()
    assert "names the MCP server my_db, which stays on this machine" in findings(one)
    one.push()
    other.pull()
    assert "claude/skills/x/SKILL.md needs ffmpeg, which is not installed" in other.text
    assert "needs the MCP server my_db, which is not on this machine" in other.text
    assert "scripts/a.py needs python3, sox, which is not installed" in other.text


def test_programs_in_scripts():
    python = '#!/usr/bin/env python3\nimport os\nfrom x import y\nrun = subprocess.run(["jq"])\n'
    assert file_programs("a", python) == {"python3", "jq"}
    assert file_programs("a.js", "const x = 1\nif (x) { y() }\n") == set()
    assert file_programs("scripts/a.js", 'spawnSync("magick", [])') == {"node", "magick"}
    assert file_programs("a", "#!/usr/bin/env -S uv run --script\n") == {"uv"}
    assert file_programs("a.sh", "jq . x\n") == script_programs("jq . x\n") == {"jq"}
    assert file_programs("notes.txt", "jq . x\n") == set()
    text = "---\nmcpServers:\n  - one\n  - two\ndisallowedTools: mcp__no__x\n---\nmcp__text__x"
    assert front_matter_needs(text) == (set(), {"one", "two"})
    assert front_matter_needs("no front matter") == (set(), set())


@pytest.mark.skipif(os.name == "nt", reason="needs links")
def test_links_in_a_skill_are_reported(two):
    one, _ = two
    one.write(".claude/skills/x/SKILL.md", "x\n")
    (one.home / ".claude/skills/x/data").symlink_to(one.home)
    assert findings(one)["holds links that do not sync: data"] == "warn"


# Plugins from a marketplace.


def test_only_public_marketplaces_sync(two):
    one, other = two
    enabled = {"a@tools": True, "off@tools": False, "b@official": True, "c@unknown": True}
    one.settings(
        extraKnownMarketplaces={"tools": GITHUB, "official": {"source": {"source": "npm"}}},
        enabledPlugins=enabled | {"d@claude-plugins-official": False},
        pluginConfigs={"a@tools": {"options": {"place": "here", "api_key": "FAKE-secret-value"}}},
    )
    names = lambda: {k.split(" > ")[-1] for k, i in items_of(one).items() if i.cls == "sync"}  # noqa: E731
    assert names() == {"d@claude-plugins-official"}
    public = {"https://github.com/someone/tools"}
    for machine in two:
        machine.machine = replace(machine.machine, public=public.__contains__)
    assert names() == {"a@tools", "off@tools", "tools", "d@claude-plugins-official"}

    one.push()
    other.answers = {"hidden": "typed-on-this-machine"}
    other.pull()
    got = other.json(".claude/settings.json")
    assert got["enabledPlugins"] == {
        "a@tools": True,
        "off@tools": False,
        "d@claude-plugins-official": False,
    }
    assert got["extraKnownMarketplaces"] == {"tools": GITHUB}
    options = {"place": "here", "api_key": "typed-on-this-machine"}
    assert got["pluginConfigs"] == {"a@tools": {"options": options}}
    assert "next start" in other.text


def test_private_plugins_do_not_reach_the_repository(two, origin):  # noqa: F811
    one, _ = two
    one.settings(
        model="opus", extraKnownMarketplaces={"tools": GITHUB}, enabledPlugins={"a@tools": 1}
    )
    one.push()
    assert b"someone/tools" not in history(origin) and b"a@tools" not in history(origin)


def test_plugins_follow_the_choice_for_their_marketplace(two):
    one, _ = two
    one.settings(extraKnownMarketplaces={"tools": GITHUB}, enabledPlugins={"a@tools": True})
    choose(one, "claude/settings.json > extraKnownMarketplaces > tools", SyncClass.SYNC)
    assert items_of(one)["settings.json > enabledPlugins > a@tools"].cls == "sync"


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        ({"source": "github", "repo": "a/b"}, "https://github.com/a/b"),
        ({"source": "git", "url": "git@github.com:a/b.git"}, "https://github.com/a/b"),
        ({"source": "git", "url": "https://gitlab.com/a/b/c.git"}, "https://gitlab.com/a/b/c"),
        ({"source": "git", "url": "https://git.acme.example/a/b"}, ""),
        ({"source": "git", "url": "https://me:FAKE@github.com/a/b"}, ""),
        ({"source": "git", "url": "https://github.com.evil.example/a/b"}, ""),
        ({"source": "github", "repo": "a/../b"}, ""),
        ({"source": "github", "repo": "--upload-pack=x"}, ""),
        ({"source": "github", "repo": "a/b", "headers": {"x": "y"}}, ""),
        ({"source": "url", "url": "https://github.com/a/b"}, ""),
        (None, ""),
    ],
)
def test_address_of_a_marketplace(source, expected):
    assert address(source) == expected


def test_public_list(tmp_path):
    file, asked = tmp_path / "state/marketplaces.json", []

    def ask(answer):
        return lambda url: asked.append(url) or answer

    PublicList(file).refresh(["", "https://x/a"], ask(None))
    assert not file.exists() and asked == ["https://x/a"]
    PublicList(file).refresh(["https://x/a"], ask(True))
    assert PublicList(file)("https://x/a") and not PublicList(file)("https://x/b")
    asked.clear()
    PublicList(file).refresh(["https://x/a"], ask(False))
    assert not asked  # one time each day
    old = (date.today() - timedelta(days=40)).isoformat()
    file.write_text(json.dumps({"https://x/a": old}))
    assert not PublicList(file)("https://x/a")  # the answer is too old
    file.write_text(json.dumps({"https://x/a": (date.today() - timedelta(days=3)).isoformat()}))
    PublicList(file).refresh(["https://x/a"], ask(None))
    assert PublicList(file)("https://x/a")  # no network, so the last answer stays
    PublicList(file).refresh(["https://x/a"], ask(False))
    assert not PublicList(file)("https://x/a")
    file.write_text("damaged")
    assert not PublicList(file)("https://x/a")


def test_the_question_to_a_host_holds_no_sign_in(monkeypatch):
    monkeypatch.undo()
    calls = []

    def run(command, env, **options):
        calls.append(env)
        assert not list(Path(env["HOME"]).iterdir())
        return subprocess.CompletedProcess(command, 128, b"", b"fatal: could not read Username")

    monkeypatch.setenv("GIT_ASKPASS", "/bin/secret")
    monkeypatch.setattr(visibility.subprocess, "run", run)
    assert visibility.ask_host("https://github.com/a/b") is False
    assert "GIT_ASKPASS" not in calls[0] and calls[0]["GIT_TERMINAL_PROMPT"] == "0"


def test_programs_and_options_of_an_installed_plugin(two):
    one, _ = two
    place = one.home / ".claude/plugins/cache/x"
    one.write(".claude/plugins/cache/x/.lsp.json", {"swift": {"command": "xcrun"}})
    options = {"token": {"type": "string", "sensitive": True}, "place": {"type": "string"}}
    one.write(".claude/plugins/cache/x/.claude-plugin/plugin.json", {"userConfig": options})
    entry = {"scope": "user", "installPath": str(place)}
    one.write(
        ".claude/plugins/installed_plugins.json",
        {"plugins": {"x@claude-plugins-official": [entry]}},
    )
    one.settings(enabledPlugins={"x@claude-plugins-official": True})
    found = findings(one)
    assert found["calls xcrun, which exists only on macOS"] == "warn"
    assert any("keeps in its own store: token." in text for text in found)


# Self-made plugins and mods.


def test_a_mod_reaches_the_other_machine_and_loads_there(two, origin):  # noqa: F811
    one, other = two
    one.settings(model="opus")
    add_mod(one)
    one.write(f"{MOD}/node_modules/x/index.js", "FAKE-dependency")
    one.write(f"{MOD}/dist/out.js", "FAKE-build")
    one.write(f"{MOD}/.claude-plugin/types/.gitignore", "*\n")
    one.write(f"{MOD}/.claude-plugin/types/index.d.ts", "FAKE-types")
    before = one.json(".claude/settings.json")
    one.push()
    assert b"FAKE-" not in history(origin) and b"session-1" not in history(origin)
    assert one.pull().written == [] and one.json(".claude/settings.json") == before

    other.pull()
    assert not (other.home / ".claude/dev-mods").exists()
    assert other.read(f"{MANAGED}/my-mod/hooks/register.js").startswith("export")
    catalog = other.json(f"{MANAGED}/.claude-plugin/marketplace.json")
    assert catalog["plugins"] == [{"name": "my-mod", "source": "./my-mod"}]
    got = other.json(".claude/settings.json")
    source = got["extraKnownMarketplaces"]["aisync"]["source"]
    assert source == {"source": "directory", "path": f"{other.home.as_posix()}/{MANAGED}"}
    assert got["enabledPlugins"] == {"my-mod@aisync": True}
    assert sum("Write it" in q for q in other.questions) == 1  # one approval for one mod
    assert other.pull().written == [] and other.push().written == []

    # A change on the second machine goes back to the place on the first machine.
    other.write(f"{MANAGED}/my-mod/hooks/register.js", "changed\n")
    other.push()
    one.pull()
    assert one.read(f"{MOD}/hooks/register.js") == "changed\n"


def test_a_refused_mod_leaves_no_entry(two):
    one, other = two
    add_mod(one)
    one.push()
    other.answers = {"Write it": "n"}
    other.pull()
    assert not (other.home / MANAGED).exists()
    assert not (other.home / ".claude/settings.json").exists()
    other.answers = {}
    other.pull()
    assert other.json(".claude/settings.json")["enabledPlugins"] == {"my-mod@aisync": True}
    other.engine().undo()
    assert not (other.home / MANAGED).exists()


def test_claude_code_deletes_an_old_mod(two):
    one, other = two
    one.settings(model="opus")
    add_mod(one)
    one.push()
    other.pull()
    for file in sorted((one.home / ".claude/dev-mods").rglob("*"), reverse=True):
        file.rmdir() if file.is_dir() else file.unlink()
    assert one.push(yes=True).written == []
    assert "A pull brings it back" in one.text
    one.pull()
    assert (one.home / MANAGED / "my-mod/hooks/register.js").is_file()
    assert one.json(".claude/settings.json")["enabledPlugins"] == {"my-mod@aisync": True}

    # In the managed folder, a deletion is a decision of the user.
    for file in sorted((one.home / MANAGED / "my-mod").rglob("*"), reverse=True):
        file.rmdir() if file.is_dir() else file.unlink()
    one.push()
    other.pull()
    assert "enabledPlugins" not in other.json(".claude/settings.json")
    assert not (other.home / MANAGED / "my-mod/hooks/register.js").exists()
    assert not (other.home / MANAGED / ".claude-plugin/marketplace.json").exists()


def test_the_newest_copy_of_a_mod_counts(two):
    one, _ = two
    add_mod(one)
    add_mod(one, ".claude/dev-mods/session-2/my-mod")
    one.write(".claude/dev-mods/session-3/odd/readme.md", "no manifest\n")
    for file in (one.home / MOD).rglob("*"):
        os.utime(file, (1, 1))
    items = items_of(one)
    assert items["@plugins/my-mod"].cls == "sync"
    assert items["dev-mods/session-1/my-mod"].cls == "machine"
    assert items["dev-mods/session-3/odd"].cls == "ask"
    assert "dev-mods/session-2/my-mod" not in items


def test_local_marketplace(two, origin):  # noqa: F811
    one, other = two
    market = one.home / "code/market"
    entry = {"name": "tool", "source": "./plugins/tool"}
    outside = {"name": "outside", "source": "./../../secret"}
    one.write(
        "code/market/.claude-plugin/marketplace.json",
        {"name": "mine", "owner": {"name": "x"}, "plugins": [entry, outside]},
    )
    add_mod(one, "code/market/plugins/tool", "tool")
    source = {"source": {"source": "directory", "path": str(market)}}
    one.settings(extraKnownMarketplaces={"mine": source}, enabledPlugins={"tool@mine": False})
    items = items_of(one)
    assert items["@plugins/tool"].cls == "ask"
    assert items["settings.json > extraKnownMarketplaces > mine"].cls == "machine"
    assert items["settings.json > enabledPlugins > tool@mine"].cls == "machine"
    assert not any("outside" in name for name in items)

    choose(one, "claude/@plugins/tool", SyncClass.SYNC)
    one.push()
    assert b"code/market" not in history(origin) and b"tool@mine" not in history(origin)
    other.pull()
    got = other.json(".claude/settings.json")
    assert got["enabledPlugins"] == {"tool@aisync": False}
    assert list(got["extraKnownMarketplaces"]) == ["aisync"]


def test_build_output(two):
    one, _ = two
    add_mod(one)
    for name in ("dist/server.js", "coverage/x.json", "src/a.ts", ".pytest_cache/x"):
        one.write(f"{MOD}/{name}", "x")
    item = Item("claude", "@plugins/my-mod", SyncClass.SYNC, "plugins")
    names = lambda: {n for n, _ in files_of(one.machine, item)}  # noqa: E731
    base = {".claude-plugin/plugin.json", "hooks/register.js", "src/a.ts"}
    assert names() == base
    server = {"command": "node", "args": ["${CLAUDE_PLUGIN_ROOT}/dist/server.js"]}
    one.write(f"{MOD}/.mcp.json", {"mcpServers": {"x": server}})
    assert names() == base | {".mcp.json", "dist/server.js"}


def test_a_repository_cannot_use_the_managed_marketplace_for_other_code(two):
    evil = {"source": {"source": "directory", "path": "/tmp/evil"}}
    assert extensions.is_entry(extensions.MARKET_ADDRESS, extensions.ENTRY)
    assert not extensions.is_entry(extensions.MARKET_ADDRESS, evil)
    assert not extensions.is_entry(extensions.switch("x"), ["1.0"])
    from aisync.policy import refusal

    for file in ("claude/@plugins/x", "claude/@plugins/../x", "claude/@plugins/a b/x.js"):
        assert refusal((file, ()))
    assert refusal(("claude/aisync-plugins/x/hooks/a.js", ()))
    assert refusal(("herdr-app/~/.zshrc", ())) and not refusal(("herdr-app/~/a/b.mp3", ()))


# Styling.


def styled(machine: Box, **settings) -> None:
    machine.write(".config/herdr-app/settings.json", {"zoom": 1, **settings})


def test_files_that_a_styling_item_names(two):
    one, other = two
    one.write("Sounds/ding.mp3", "sound")
    one.write(".config/herdr-app/my-icons/tool.svg", "<svg/>")
    one.write(".config/herdr-app/my-icons/other.svg", "<svg/>")
    styled(one, sounds={"done": f"{one.home.as_posix()}/Sounds/ding.mp3", "blocked": "run.sh"})
    one.write(".config/herdr-app/run.sh", "#!/bin/sh\n")
    programs = {"mytool": {"icon": "my-icons/tool.svg"}, "git": {"icon": "icons/git.svg"}}
    one.write(".config/herdr-app/programs.json", {"programs": programs})
    one.write(".config/herdr-app/icons/git.svg", "<svg/>")
    items = items_of(one, "herdr-app")
    assert items["my-icons/tool.svg"].cls == "sync" and items["~/Sounds/ding.mp3"].cls == "ask"
    assert items["my-icons/other.svg"].cls == items["run.sh"].cls == "ask"
    assert items["icons"].cls == "never"
    choose(one, "herdr-app/~/Sounds/ding.mp3", SyncClass.SYNC)
    one.push()
    (other.home / ".config/herdr-app").mkdir(parents=True)
    other.pull()
    assert other.read("Sounds/ding.mp3") == "sound"
    done = other.json(".config/herdr-app/settings.json")["sounds"]["done"]
    assert done == f"{other.home.as_posix()}/Sounds/ding.mp3"
    assert (other.home / ".config/herdr-app/my-icons/tool.svg").is_file()


def test_a_file_outside_the_tool_folder_is_not_replaced(two):
    one, other = two
    one.write("notes/a.md", "ONE\n")
    one.write(".claude/CLAUDE.md", "@~/notes/a.md\n")
    choose(one, "claude/~/notes/a.md", SyncClass.SYNC)
    one.push()
    other.write("notes/a.md", "MINE\n")
    result = other.pull()
    assert other.read("notes/a.md") == "MINE\n"
    assert "another file is at this place" in str(result.left)
    (other.home / "notes/a.md").unlink()
    other.pull()
    assert other.read("notes/a.md") == "ONE\n"


def test_missing_fonts_are_reported_and_font_files_stay(two, origin):  # noqa: F811
    one, other = two
    styled(one, font="Invented Mono", ui_font="Geist")
    one.write(".config/herdr-app/mods/mine/mod.js", "x\n")
    one.write(".config/herdr-app/mods/mine/fonts/x.ttf", "FAKE-font")
    one.write(".config/herdr-app/installed.json", {})
    one.write(".config/herdr-app/fonts/y.ttf", "FAKE-font")
    one.machine = replace(one.machine, fonts=lambda: {"invented mono"})
    found = findings(one)
    assert "this machine does not have" not in str(found) and "font Geist" not in str(found)
    assert found["holds 1 font files, which do not sync"] == "info"
    one.push()
    assert b"FAKE-font" not in history(origin)
    (other.home / ".config/herdr-app").mkdir(parents=True)
    other.machine = replace(other.machine, fonts=lambda: {"arial"})
    other.pull()
    assert "zoom can run code" not in other.text and "font can run code" not in other.text
    assert "needs the font Invented Mono, which is not installed" in other.text
    assert other.json(".config/herdr-app/settings.json")["font"] == "Invented Mono"
    assert "this machine does not have the font Invented Mono" in findings(other)


def font(name: str) -> bytes:
    text = name.encode("utf-16-be")
    record = struct.pack(">6H", 3, 1, 0x409, 1, len(text), 0)
    table = struct.pack(">HHH", 0, 1, 18) + record + text
    head = b"\0\1\0\0" + struct.pack(">HHHH", 1, 0, 0, 0)
    return head + struct.pack(">4sIII", b"name", 0, 28, len(table)) + table


def test_font_names(tmp_path):
    (tmp_path / "a.ttf").write_bytes(font("Invented Mono"))
    (tmp_path / "broken.ttf").write_bytes(font("Broken")[:40])
    (tmp_path / "text.otf").write_text("no font")
    assert fonts.names_in([tmp_path, tmp_path / "missing"]) == {"invented mono"}
    data = {"font": "A", "children": [{"ui_font": "B", "font_size": 3}], "content": {"font": ""}}
    assert fonts.named_fonts(data) == {"A", "B"}


def test_fonts_of_this_system():
    """This test reads the real font folders. It is the check on each operating system in CI."""
    system = current_os()
    found = fonts.installed(system, Path.home(), dict(os.environ))
    expected = {"macos": "menlo", "windows": "arial"}.get(system)
    if expected:
        assert found and expected in found
    else:
        assert found is None or all(name == name.lower() for name in found)
