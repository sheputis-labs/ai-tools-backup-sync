"""Read the live content of items as small pieces of text for the analysis."""

from collections.abc import Iterator, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .documents import DocumentError, get_path, load
from .fonts import SUFFIXES
from .herdr import GENERATED
from .inventory import locate
from .machine import Machine
from .model import Item
from .shell import interpreter, is_shell

SKIP_FOLDERS = {
    *(".git", "node_modules", "__pycache__", ".venv"),
    *(".pytest_cache", ".ruff_cache", ".mypy_cache", ".nyc_output", ".turbo", ".cache"),
}
# Only for plugins and mods. A skill can use these names for its own content.
BUILD_FOLDERS = {"dist", "build", "out", "target", "coverage"}
CODE_SUFFIXES = {".json", ".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".sh", ".py"}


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
        return not self.key and (self.text.startswith("#!") or self.name.endswith(shell))

    @property
    def name(self) -> str:
        return (self.file or self.item.path).lower()

    @property
    def shell(self) -> bool:
        """A script for a Unix shell, and not for Python or Node."""
        return self.script and is_shell(self.name, interpreter(self.text))


def files_of(machine: Machine, item: Item) -> list[tuple[str, Path]]:
    """Files of an item with their relative names. Links are not followed."""
    start = locate(machine, item)
    if start.is_symlink() and item.link_target:
        return []
    if start.is_file():
        return [("", start)]
    build = BUILD_FOLDERS if item.group == "plugins" else set()
    found = list(_walk(start, item, build))
    if build:
        found += [
            e for name in _named_builds(start, found) for e in _walk(start / name, item, build)
        ]
    return sorted((file.relative_to(start).as_posix(), file) for file in found)


def _walk(start: Path, item: Item, build: set[str]) -> Iterator[Path]:
    for folder, names, files in start.walk():
        names[:] = sorted(n for n in names if n not in SKIP_FOLDERS | build)
        for file in (folder / name for name in files):
            font = item.tool == "herdr-app" and file.suffix.lower() in SUFFIXES
            if file.name not in GENERATED and not font and file.is_file() and not file.is_symlink():
                yield file


def _named_builds(start: Path, sources: list[Path]) -> list[str]:
    """Build folders at the top that the plugin itself uses, for example `dist/server.js`."""
    names = [n for n in sorted(BUILD_FOLDERS) if (start / n).is_dir()]
    texts = [f.read_bytes() for f in sources if f.suffix in CODE_SUFFIXES] if names else []
    return [n for n in names if any(f"{n}/".encode() in text for text in texts)]


def left_out(machine: Machine, item: Item) -> tuple[list[str], list[str]]:
    """Links and font files in a folder item. They do not sync."""
    start = locate(machine, item)
    links, fonts = [], []
    if item.key or item.link_target or not start.is_dir():
        return links, fonts
    for folder, names, files in start.walk():
        links += [folder / n for n in (*names, *files) if (folder / n).is_symlink()]
        names[:] = [n for n in names if n not in SKIP_FOLDERS]
        if item.tool == "herdr-app":
            fonts += [folder / n for n in files if Path(n).suffix.lower() in SUFFIXES]
    return [[p.relative_to(start).as_posix() for p in sorted(g)] for g in (links, fonts)]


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
