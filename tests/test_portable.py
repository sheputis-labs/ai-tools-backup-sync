import os
import random

import pytest

from aisync.documents import parse
from aisync.layers import Edit, LayerError, layer_folders, merge, plan_edits, write_back
from aisync.portable import RoundTripError, same
from aisync.secrets import Placeholders, capture_item, capture_piece
from aisync.variables import MissingVariables, VariableError, Variables, map_strings


def capture_text(text, variables):
    return capture_piece(text, variables, Placeholders(), {})


def capture_value(value, variables):
    return capture_item(value, (), variables, Placeholders(), [])


MAC = Variables({"home": "/Users/jo", "claude_home": "/Users/jo/.claude", "projects": "/srv/code"})
LINUX = Variables({"home": "/home/jo", "claude_home": "/cfg", "projects": "/data/p"})
WINDOWS = Variables(
    {"home": "C:\\Users\\Jo", "claude_home": "C:/Users/Jo/.claude", "projects": "D:/Code"},
    windows=True,
)


@pytest.mark.parametrize(
    ("live", "portable", "linux"),
    [
        ("bash /Users/jo/.claude/s.sh", "bash ${aisync:claude_home}/s.sh", "bash /cfg/s.sh"),
        ("'/Users/jo'", "'${aisync:home}'", "'/home/jo'"),
        ("In /Users/jo.", "In ${aisync:home}.", "In /home/jo."),
        ("/Users/john /Users/jo-x /Users/jo.bak", None, "/Users/john /Users/jo-x /Users/jo.bak"),
        ("/mnt/Users/jo", None, "/mnt/Users/jo"),
        ("a:/srv/code:/b", "a:${aisync:projects}:/b", "a:/data/p:/b"),
        ("Read(/Users/jo/**)", "Read(${aisync:home}/**)", "Read(/home/jo/**)"),
        ("${aisync:home}", "${aisync:escape}home}", "${aisync:home}"),
        ("${HOME} {{x}}", None, "${HOME} {{x}}"),
    ],
)
def test_capture_and_render(live, portable, linux):
    result = capture_text(live, MAC)
    assert result == (portable or live)
    assert MAC.render(result) == live
    assert LINUX.render(result) == linux


def test_windows_forms():
    text = r'"C:\Users\Jo\.claude\s.sh" C:/Users/Jo/x D:\Code. C:\Users\John'
    portable = capture_text(text, WINDOWS)
    assert portable == (
        '"${aisync:back:claude_home/s.sh}" ${aisync:home}/x '
        "${aisync:back:projects}. C:\\Users\\John"
    )
    assert WINDOWS.render(portable) == text
    assert MAC.render(portable).startswith('"/Users/jo/.claude/s.sh" /Users/jo/x /srv/code.')


def test_line_endings_become_lf():
    assert capture_text("a\r\nb\r\n", MAC) == "a\nb\n"


def test_missing_value_is_named():
    with pytest.raises(MissingVariables) as error:
        MAC.render("${aisync:tools}/x ${aisync:back:other/y}")
    assert error.value.names == ["other", "tools"]


def test_secret_token_stays():
    assert MAC.render("${aisync:secret:API}") == "${aisync:secret:API}"


@pytest.mark.parametrize("value", ["/", "relative", "", "C:/"])
def test_a_variable_cannot_be_a_top_folder(value):
    with pytest.raises(VariableError):
        Variables({"x": value})


def test_symlinked_folder(tmp_path):
    real = tmp_path / "Documents" / "Projects"
    real.mkdir(parents=True)
    link = tmp_path / "Projects"
    try:
        os.symlink(real, link, target_is_directory=True)
    except OSError:
        pytest.skip("this account cannot create symlinks")
    here = Variables({"projects": str(link)}, windows=os.name == "nt")
    text = f"{real.resolve().as_posix()}/a {link.as_posix()}/b"
    portable = capture_text(text, here)
    assert portable == "${aisync:projects:real}/a ${aisync:projects}/b"
    assert here.render(portable) == text
    assert LINUX.render(portable) == "/data/p/a /data/p/b"


def test_values_keep_their_types():
    value = {"a": [1, 1.0, True, None, "/Users/jo/x"], "/Users/jo": {}}
    portable = capture_value(value, MAC)
    assert portable == {"a": [1, 1.0, True, None, "${aisync:home}/x"], "${aisync:home}": {}}
    assert same(map_strings(portable, MAC.render), value)
    assert not same({"a": 1}, {"a": True})
    toml = parse('[p]\nd = "/srv/code"\n', "toml").data["p"]
    assert capture_value(toml, MAC) == {"d": "${aisync:projects}"}


def test_wrong_round_trip_stops(monkeypatch):
    monkeypatch.setattr(MAC, "render", lambda text, secrets: text + "x")
    with pytest.raises(RoundTripError):
        capture_text("a", MAC)


BASE = {"model": "a", "statusLine": {"command": "bash x", "padding": 1}, "list": [1, 2]}


def test_layers_merge_by_key():
    windows = {"statusLine": {"command": "pwsh x"}}
    merged = merge([BASE, windows])
    assert merged == {**BASE, "statusLine": {"command": "pwsh x", "padding": 1}}
    assert BASE["statusLine"]["command"] == "bash x"


def test_a_change_goes_to_the_layer_that_holds_the_value():
    layers = [BASE, {}, {"model": "machine"}]
    new = merge(layers) | {"model": "new", "added": 1}
    assert plan_edits(layers, new) == [Edit(2, ("model",), "new"), Edit(0, ("added",), 1)]


def test_a_deleted_key_leaves_each_layer():
    layers = [BASE, {"model": "b"}]
    new = {k: v for k, v in BASE.items() if k != "model"}
    assert {e.layer for e in plan_edits(layers, new) if e.delete} == {0, 1}


def test_write_back_keeps_toml_comments():
    base = parse('# mine\n[theme]\nname = "nord" # best\n', "toml")
    os_layer = parse('[theme]\naccent = "red"\n', "toml")
    new = {"theme": {"name": "nord", "accent": "blue"}}
    assert write_back([base, os_layer], new) == {1}
    assert "# best" in base.dump()
    assert os_layer.dump() == '[theme]\naccent = "blue"\n'


def test_type_clash_between_layers_needs_a_decision():
    with pytest.raises(LayerError):
        plan_edits([{"a": {"x": 1}}, {"a": 5}], {"a": {"z": 1}})


def test_random_changes_merge_to_the_new_data():
    make = random.Random(7)  # noqa: S311

    def data(depth=0):
        keys = make.sample("abcd", make.randint(0, 4))
        return {
            k: data(depth + 1)
            if depth < 2 and make.random() < 0.5
            else make.choice([1, True, "x", [1]])
            for k in keys
        }

    done = 0
    for _ in range(3000):
        layers, new = [data(), data(), data()], data()
        copies = [parse("{}", "json") for _ in layers]
        for document, layer in zip(copies, layers, strict=True):
            document.data.update(merge([layer]))
        try:
            write_back(copies, new)
        except LayerError:
            continue
        done += 1
        assert same(merge([c.data for c in copies]), new)
    assert done > 1500


def test_layer_folders_for_wsl(tmp_path):
    found = layer_folders(tmp_path / "p", tmp_path / "s", "wsl", ["work"], "m1")
    names = [f.relative_to(tmp_path).as_posix() for f in found]
    assert names == [
        "p/base",
        "p/layers/os/linux",
        "p/layers/os/wsl",
        "p/layers/role/work",
        "s/layers/machine/m1",
    ]
