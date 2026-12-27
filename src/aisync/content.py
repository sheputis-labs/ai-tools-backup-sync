"""Read the live content of items as small pieces of text for the analysis."""

from collections.abc import Iterator, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .documents import DocumentError, get_path, load
from .herdr import GENERATED
from .inventory import locate
from .machine import Machine
from .model import Item

SKIP_FOLDERS = {".git", "node_modules", "__pycache__", ".venv", ".pytest_cache", ".ruff_cache"}


@dataclass(frozen=True)
class Piece:
    item: Item
    text: str = field(repr=False)
    file: str = ""  # path of the file in the item folder
    key: tuple[str, ...] = ()  # full key path of a value
    crlf: bool = False

    @property
    def structured(self) -> bool:
        return bool(self.key)

    @property
    def script(self) -> bool:
        shell = (".sh", ".bash", ".zsh", ".ps1", ".bat", ".cmd")
        name = self.file or self.item.path
        return not self.key and (self.text.startswith("#!") or name.lower().endswith(shell))


def files_of(machine: Machine, item: Item) -> list[tuple[str, Path]]:
    """Files of an item with their relative names. Links are not followed."""
    start = locate(machine, item)
    if start.is_symlink() and item.link_target:
        return []
    if start.is_file():
        return [("", start)]
    found = []
    for folder, names, files in start.walk():
        names[:] = sorted(n for n in names if n not in SKIP_FOLDERS)
        found += [
            (file.relative_to(start).as_posix(), file)
            for file in (folder / name for name in sorted(files))
            if file.name not in GENERATED and file.is_file() and not file.is_symlink()
        ]
    return found


def value_of(machine: Machine, item: Item) -> Any:
    """The live value of an item that is one key. None if the file does not parse."""
    file = locate(machine, item)
    try:
        value = get_path(load(file, "toml" if file.suffix == ".toml" else "json").data, item.key)
    except (DocumentError, OSError, KeyError, IndexError, TypeError, ValueError):
        return None
    unwrap = getattr(value, "unwrap", None)
    return unwrap() if unwrap else value


def pieces(machine: Machine, item: Item) -> Iterator[Piece]:
    if item.error:
        return
    if item.key:
        for key, text in _strings(value_of(machine, item), item.key):
            yield Piece(item, text, key=key)
        return
    for name, file in files_of(machine, item):
        try:
            text = file.read_bytes().decode("utf-8-sig")
        except (OSError, UnicodeDecodeError):
            continue  # an image or another binary file has no text to check
        if "\0" not in text:
            yield Piece(item, text.replace("\r\n", "\n"), name, crlf="\r\n" in text)


def _strings(value: Any, key: tuple[str, ...]) -> Iterator[tuple[tuple[str, ...], str]]:
    if isinstance(value, str):
        yield key, value
    elif isinstance(value, Mapping):
        for name, child in value.items():
            if "/" in name or "\\" in name:
                yield (*key, name), name
            yield from _strings(child, (*key, name))
    elif isinstance(value, list):
        for number, child in enumerate(value):
            yield from _strings(child, (*key, str(number)))
