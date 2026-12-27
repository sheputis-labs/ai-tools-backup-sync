"""Read and write JSON and TOML without loss of unknown keys, order, or TOML comments."""

import codecs
import json
import re
from collections.abc import Iterator, Mapping, MutableMapping
from contextlib import suppress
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
    spaces: bool = False  # after the marks of a file with one line

    def dump(self) -> str:
        if self.kind == "toml":
            return tomlkit.dumps(self.data)
        separators = (",", ":") if self.indent is None and not self.spaces else None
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
    if re.search(r"\\u[dD][89a-fA-F]", text):  # half of a pair, which no file can hold
        try:
            json.dumps(data, ensure_ascii=False).encode()
        except UnicodeEncodeError:
            raise DocumentError("the JSON holds a character that is not complete") from None
    match = re.match(r"\s*\{\r?\n([ \t]+)", text)
    indent = match.group(1) if match else (None if data else 2)
    spaces = re.match(r'\s*\{\s*"(?:[^"\\]|\\.)*"\s*:\s', text) is not None
    return Document("json", data, indent, text.endswith("\n"), spaces)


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
        child: Any = data.get(part)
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


def numbers(value: Any, key: tuple[str, ...] = ()) -> Iterator[tuple[tuple[str, ...], str]]:
    """Each number in a value as text, with its key path."""
    if isinstance(value, Mapping | list):
        pairs = value.items() if isinstance(value, Mapping) else enumerate(value)
        for name, child in pairs:
            yield from numbers(child, (*key, str(name)))
    elif isinstance(value, int | float) and not isinstance(value, bool):
        yield key, str(value)


def readable(content: bytes) -> tuple[str | None, bool]:
    """The text of a file, and True if it is not UTF-8. None for an image and similar files."""
    with suppress(UnicodeDecodeError):
        text = content.decode("utf-8-sig")
        if "\0" not in text:
            return text, False
    if content.startswith((codecs.BOM_UTF32_LE, codecs.BOM_UTF32_BE)):
        return content.decode("utf-32", "replace"), True
    if content.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
        return content.decode("utf-16", "replace"), True
    half = max(len(content) // 2, 1)
    for name, zeros in (("utf-16-le", content[1::2]), ("utf-16-be", content[::2])):
        if zeros.count(0) > half * 0.6:
            return content.decode(name, "replace"), True
    start = content[:4096]
    control = sum(b < 9 or (13 < b < 32 and b != 27) for b in start)
    if control <= len(start) // 50:
        return content.decode("latin-1"), True
    return None, True
