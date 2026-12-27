import json

import pytest

from aisync.documents import DocumentError, get_path, parse, set_path

TOML = '# top\nb = 1 # why\n\n[z]\nname = "x"\n\n[a."/p q"]\ntrust = "yes"\n'


@pytest.mark.parametrize(
    "text",
    [
        '{\n  "z": 1.0,\n  "a": {\n    "ü": [\n      1,\n      2\n    ]\n  }\n}\n',
        '{\n\t"a": 1\n}',
        '{"a":1,"b":[1,2]}',
        '{"a": 1, "b": [1, 2]}',
        "{}\n",
    ],
)
def test_json_keeps_its_form(text):
    assert parse(text, "json").dump() == text


def test_toml_keeps_comments_and_order():
    document = parse(TOML, "toml")
    assert document.dump() == TOML
    set_path(document.data, ("z", "name"), "new")
    set_path(document.data, ("n", "m"), True)
    text = document.dump()
    assert text.startswith(TOML.replace('"x"', '"new"'))
    assert parse(text, "toml").data["n"]["m"] is True


def test_set_path_keeps_other_keys():
    document = parse('{"b": 1, "a": {"x": 1, "y": [{"k": 2}]}}', "json")
    set_path(document.data, ("a", "x"), 5)
    assert list(document.data) == ["b", "a"]
    assert json.loads(document.dump()) == {"b": 1, "a": {"x": 5, "y": [{"k": 2}]}}
    assert get_path(document.data, ("a", "y", "0", "k")) == 2


@pytest.mark.parametrize(
    ("text", "kind"),
    [("{", "json"), ("[1]", "json"), ('{"a":"s3cret","a":2}', "json"), ('a = "s3cret', "toml")],
)
def test_errors_do_not_show_content(text, kind):
    with pytest.raises(DocumentError) as error:
        parse(text, kind)
    assert "s3cret" not in str(error.value)
