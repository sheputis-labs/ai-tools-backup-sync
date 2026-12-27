"""The portable configuration as data: what is live, what is in the repository, and what was
the same on both sides after the last sync.

An address is a file and a key path. The key path is empty for a whole file. JSON and TOML
files of a tool are data, so they merge by key. All other files are blobs.
"""

import base64
import json
from collections.abc import Iterator, Mapping
from dataclasses import dataclass, field
from typing import Any

from .documents import Document, DocumentError, parse
from .portable import data_only, same
from .variables import map_strings


class _Missing:
    def __repr__(self) -> str:
        return "MISSING"

    def __copy__(self):
        return self

    def __deepcopy__(self, memo):
        return self


MISSING: Any = _Missing()
Address = tuple[str, tuple[str, ...]]
# These files also hold content that aisync does not own.
SHARED_FILES = {
    "claude/settings.json",
    "claude/.claude.json",
    "claude/keybindings.json",
    "herdr/config.toml",
    "herdr-app/shared.json",
    "herdr-app/keys.json",
}


class StateError(ValueError):
    pass


@dataclass(frozen=True)
class Blob:
    content: bytes = field(repr=False, default=b"")
    executable: bool = False
    link: str = ""  # portable link target, for a symlink

    @property
    def text(self) -> str | None:
        return decode(self.content)


def decode(content: bytes) -> str | None:
    """None for a binary file."""
    try:
        text = content.decode("utf-8")
    except UnicodeDecodeError:
        return None
    return None if "\0" in text else text


def is_data(file: str) -> bool:
    parts = file.split("/")
    known = len(parts) == 2 or (len(parts) == 3 and parts[1] in ("themes", "layouts"))
    return known and file.endswith((".json", ".toml"))


def kind_of(file: str) -> str:
    return "toml" if file.endswith(".toml") else "json"


def equal(first: Any, second: Any) -> bool:
    if first is MISSING or second is MISSING:
        return first is second
    if isinstance(first, Blob) or isinstance(second, Blob):
        return first == second
    return same(first, second)


def lookup(data: Any, key: tuple[str, ...]) -> Any:
    for part in key:
        if not isinstance(data, Mapping) or part not in data:
            return MISSING
        data = data[part]
    return data


def copy(value: Any) -> Any:
    return map_strings(value, lambda text: text)


def covers(area: Address, address: Address) -> bool:
    """True if the address is the area, or is inside it."""
    if area[1]:
        return area[0] == address[0] and address[1][: len(area[1])] == area[1]
    return address[0] == area[0] or address[0].startswith(area[0] + "/")


@dataclass
class State:
    files: dict[str, Blob] = field(default_factory=dict)
    data: dict[str, dict] = field(default_factory=dict)

    def names(self) -> set[str]:
        return {*self.files, *self.data}

    def get(self, address: Address) -> Any:
        file, key = address
        if is_data(file):
            return lookup(self.data[file], key) if file in self.data else MISSING
        return self.files.get(file, MISSING)

    def put(self, address: Address, value: Any) -> None:
        file, key = address
        if not is_data(file):
            if value is MISSING:
                self.files.pop(file, None)
            else:
                self.files[file] = value
        elif value is MISSING:
            self._remove(file, key)
        elif not key:
            self.data[file] = copy(value)
        else:
            data = self.data.setdefault(file, {})
            for part in key[:-1]:
                if not isinstance(data.get(part), dict):
                    data[part] = {}
                data = data[part]
            data[key[-1]] = copy(value)

    def _remove(self, file: str, key: tuple[str, ...]) -> None:
        """Remove a key, and each parent that becomes empty."""
        if file not in self.data:
            return
        if key and lookup(self.data[file], key) is not MISSING:
            parent = lookup(self.data[file], key[:-1])
            del parent[key[-1]]
            if not parent:
                self._remove(file, key[:-1])
        elif not key:
            del self.data[file]

    def take(self, source: "State", area: Address) -> None:
        """Make an area equal to the same area of another state."""
        if area[1] or is_data(area[0]):
            self.put(area, source.get(area))
            return
        for file in {f for f in {*self.names(), *source.names()} if covers(area, (f, ()))}:
            self.put((file, ()), source.get((file, ())))

    def under(self, area: Address) -> Iterator[tuple[str, Any]]:
        """Everything in an area, in a fixed order."""
        if area[1] or is_data(area[0]):
            value = self.get(area)
            if value is not MISSING:
                yield area[0], value
            return
        for file in sorted(self.names()):
            if covers(area, (file, ())):
                yield file, self.get((file, ()))

    def leaves(self) -> Iterator[Address]:
        """The address of each value and each file."""

        def walk(data: Mapping, key: tuple[str, ...]) -> Iterator[tuple[str, ...]]:
            for name, value in data.items():
                if isinstance(value, Mapping) and value:
                    yield from walk(value, (*key, name))
                else:
                    yield (*key, name)

        yield from ((file, ()) for file in self.files)
        for file, data in self.data.items():
            yield from ((file, key) for key in walk(data, ()))

    def clone(self) -> "State":
        return State(dict(self.files), {f: copy(d) for f, d in self.data.items()})

    def dump(self) -> bytes:
        files = {
            f: {
                "content": base64.b64encode(b.content).decode(),
                "executable": b.executable,
                "link": b.link,
            }
            for f, b in sorted(self.files.items())
        }
        data = {f: to_text(f, d) for f, d in sorted(self.data.items())}
        return json.dumps({"format": 1, "files": files, "data": data}, indent=1).encode()

    @classmethod
    def load(cls, content: bytes) -> "State":
        try:
            raw = json.loads(content)
            files = {
                f: Blob(base64.b64decode(b["content"]), b["executable"], b["link"])
                for f, b in raw["files"].items()
            }
            return cls(files, {f: read_data(f, text) for f, text in raw["data"].items()})
        except (ValueError, KeyError, TypeError, AttributeError):
            raise StateError("the record of the last sync is damaged") from None


def to_text(file: str, data: Mapping) -> str:
    document = parse("" if kind_of(file) == "toml" else "{}", kind_of(file))
    document.data.update(data)
    document.final_newline = True
    document.indent = 2
    return document.dump()


def read_document(file: str, text: str) -> Document:
    try:
        return parse(text, kind_of(file))
    except DocumentError as error:
        raise StateError(f"{file} in the repository: {error}") from None


def read_data(file: str, text: str) -> dict:
    return copy(data_only(read_document(file, text).data))
