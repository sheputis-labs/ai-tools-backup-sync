"""Read and write JSON and TOML without loss of unknown keys, order, or TOML comments."""

import json
import re
from collections.abc import Iterator, Mapping, MutableMapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import tomlkit
from tomlkit.exceptions import TOMLKitError


class DocumentError(ValueError):
    """The file does not parse. The message has the position, never the content."""


@dataclass
class Document:
    kind: str
    data: MutableMapping[str, Any]
    indent: str | int | None = 2
    final_newline: bool = True

    def dump(self) -> str:
        if self.kind == "toml":
            return tomlkit.dumps(self.data)
        separators = (",", ":") if self.indent is None else None
        text = json.dumps(self.data, ensure_ascii=False, indent=self.indent, separators=separators)
        return text + ("\n" if self.final_newline else "")


def _unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise DocumentError("a key occurs twice in one object")
    return result


def parse(text: str, kind: str) -> Document:
    if kind == "toml":
        try:
            return Document("toml", tomlkit.parse(text))
        except TOMLKitError as error:
            line = getattr(error, "line", "?")
            raise DocumentError(f"invalid TOML at line {line}") from None
    try:
        data = json.loads(text, object_pairs_hook=_unique)
    except json.JSONDecodeError as error:
        raise DocumentError(f"invalid JSON at line {error.lineno}") from None
    if not isinstance(data, dict):
        raise DocumentError("the top level is not an object")
    match = re.match(r"\s*\{\r?\n([ \t]+)", text)
    indent = match.group(1) if match else (None if data else 2)
    return Document("json", data, indent, text.endswith("\n"))


def load(path: Path, kind: str) -> Document:
    try:
        text = path.read_text(encoding="utf-8-sig")
    except UnicodeDecodeError:
        raise DocumentError("the file is not UTF-8 text") from None
    return parse(text, kind)


def get_path(data: Any, key: tuple[str, ...]) -> Any:
    for part in key:
        data = data[int(part)] if isinstance(data, list) else data[part]
    return data


def set_path(data: MutableMapping[str, Any], key: tuple[str, ...], value: Any) -> None:
    """Set one key and create missing parents. All other keys keep their place."""
    for part in key[:-1]:
        child = data.get(part)
        if not isinstance(child, Mapping):
            child = {}
            data[part] = child
            child = data[part]  # tomlkit stores its own table object
        data = child
    data[key[-1]] = value


def strings(value: Any, key: tuple[str, ...] = ()) -> Iterator[tuple[tuple[str, ...], str]]:
    """Each text in a value, with its key path. A key with a path in it counts too."""
    if isinstance(value, str):
        yield key, value
    elif isinstance(value, Mapping):
        for name, child in value.items():
            if "/" in name or "\\" in name:
                yield (*key, name), name
            yield from strings(child, (*key, name))
    elif isinstance(value, list):
        for number, child in enumerate(value):
            yield from strings(child, (*key, str(number)))
