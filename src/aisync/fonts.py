"""The fonts of this machine. Only the names count, and no font file ever syncs."""

import os
import struct
import subprocess
from collections.abc import Iterable, Iterator, Mapping
from pathlib import Path
from typing import Any

from .programs import required

SUFFIXES = {".ttf", ".otf", ".ttc", ".otc", ".woff", ".woff2"}
_KEYS = {"font", "ui_font"}
_FAMILY_IDS = {1, 4, 16}  # family, full name, typographic family


def named_fonts(data: Any) -> set[str]:
    """Each font that a layout or a settings file names, at any depth."""
    found: set[str] = set()
    if isinstance(data, Mapping):
        for key, value in data.items():
            if key in _KEYS and isinstance(value, str) and value:
                found.add(value)
            else:
                found |= named_fonts(value)
    elif isinstance(data, list):
        for value in data:
            found |= named_fonts(value)
    return found


def installed(os_name: str, home: Path, env: Mapping[str, str]) -> set[str] | None:
    """Names in lowercase. None means that this machine cannot tell."""
    found = names_in(_folders(os_name, home, env))
    if os_name in ("linux", "wsl"):
        try:
            command = [required("fc-list"), ":", "family"]
            done = subprocess.run(command, capture_output=True, timeout=20, check=False)
            listed = done.stdout.decode("utf-8", "replace").replace("\n", ",").split(",")
            found |= {name.strip().lower() for name in listed if name.strip()}
        except (OSError, subprocess.TimeoutExpired):
            pass
    return found or None


def names_in(folders: Iterable[Path]) -> set[str]:
    names: set[str] = set()
    for folder in folders:
        for file in sorted(folder.rglob("*")) if folder.is_dir() else ():
            if file.suffix.lower() in SUFFIXES:
                try:
                    names |= {n.lower() for n in families(file)}
                except (OSError, struct.error, ValueError):
                    continue  # a damaged font has no name
    return names


def _folders(os_name: str, home: Path, env: Mapping[str, str]) -> list[Path]:
    if os_name == "macos":
        system = Path("/System/Library")
        assets = system / "AssetsV2"
        found = sorted(assets.glob("com_apple_MobileAsset_Font*")) if assets.is_dir() else []
        return [home / "Library/Fonts", Path("/Library/Fonts"), system / "Fonts", *found]
    if os_name == "windows":
        local = env.get("LOCALAPPDATA") or str(home / "AppData" / "Local")
        windows = env.get("WINDIR") or env.get("SystemRoot") or "C:\\Windows"
        return [Path(windows, "Fonts"), Path(local, "Microsoft", "Windows", "Fonts")]
    data = env.get("XDG_DATA_HOME") or str(home / ".local" / "share")
    shared = [Path("/usr/share/fonts"), Path("/usr/local/share/fonts")]
    return [Path(data, "fonts"), home / ".fonts", *shared]


def families(file: Path) -> set[str]:
    """The names in a TrueType or OpenType file. Web fonts are compressed, so they have none."""
    with file.open("rb") as stream:
        head = _read(stream, 0, 12)
        if head[:4] == b"ttcf":
            count = min(struct.unpack(">I", head[8:12])[0], 256)
            starts = struct.unpack(f">{count}I", _read(stream, 12, 4 * count))
        elif head[:4] in (b"\0\1\0\0", b"OTTO", b"true"):
            starts = (0,)
        else:
            return set()
        return {name for start in starts for name in _names(stream, start)}


def _read(stream, position: int, size: int) -> bytes:
    stream.seek(position, os.SEEK_SET)
    content = stream.read(size)
    if len(content) != size:
        raise ValueError("the font file is too short")
    return content


def _names(stream, start: int) -> Iterator[str]:
    tables = struct.unpack(">H", _read(stream, start + 4, 2))[0]
    directory = _read(stream, start + 12, 16 * tables)
    for number in range(tables):
        tag, _, offset, size = struct.unpack(">4sIII", directory[16 * number : 16 * number + 16])
        if tag == b"name" and size < 1 << 20:
            yield from _table(_read(stream, offset, size))


def _table(table: bytes) -> Iterator[str]:
    _, count, strings = struct.unpack(">HHH", table[:6])
    for number in range(count):
        record = table[6 + 12 * number : 18 + 12 * number]
        platform, _, _, name, size, offset = struct.unpack(">6H", record)
        if name in _FAMILY_IDS:
            raw = table[strings + offset : strings + offset + size]
            text = raw.decode("mac_roman" if platform == 1 else "utf-16-be", "replace")
            if text.strip():
                yield text.strip()
