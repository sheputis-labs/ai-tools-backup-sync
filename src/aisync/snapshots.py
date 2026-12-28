"""Copies of live files from before a write, so that `aisync undo` can bring them back."""

import hashlib
import json
import os
import shutil
from collections.abc import Iterable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from .documents import DocumentError, parse
from .private import write_private

KEEP = 20


class SnapshotError(RuntimeError):
    pass


class Snapshot:
    """The record is on the disk before each write, so a crash loses nothing."""

    def __init__(self, folder: Path):
        self.folder = folder
        self.entries: list[dict] = []

    @classmethod
    def begin(cls, root: Path, files: dict[str, bytes]) -> "Snapshot":
        name = datetime.now(UTC).strftime("%Y%m%dT%H%M%S%f")
        snapshot = cls(root / name)
        for file, content in files.items():
            write_private(snapshot.folder / file, content)
        snapshot._save()
        for old in list_snapshots(root)[:-KEEP]:
            shutil.rmtree(old)
        return snapshot

    @classmethod
    def load(cls, folder: Path) -> "Snapshot":
        snapshot = cls(folder)
        try:
            snapshot.entries = json.loads((folder / "manifest.json").read_text("utf-8"))
        except (OSError, ValueError):
            raise SnapshotError("the snapshot is damaged") from None
        return snapshot

    def _save(self) -> None:
        text = json.dumps(self.entries, ensure_ascii=False, indent=1)
        write_private(self.folder / "manifest.json", text.encode())

    def record(self, path: Path, names: tuple[str, ...] = (), before: str = "") -> None:
        """`names` limits the copy to these top-level keys, for a file with account data.
        `before` is the hash of the old content."""
        entry: dict[str, Any] = {"path": str(path), "kind": "absent", "after": None}
        entry["names"] = list(names)
        entry["before"] = before
        if path.is_symlink():
            entry |= {"kind": "link", "link": os.readlink(path)}
        elif path.is_file():
            copy = f"{len(self.entries)}.old"
            content = path.read_bytes()
            entry |= {"kind": "file", "copy": copy, "mode": path.stat().st_mode & 0o777}
            content = json.dumps(top_values(content, names)).encode() if names else content
            write_private(self.folder / copy, content)
        self.entries.append(entry)
        self._save()

    def done(self, path: Path, after: str, made: list[Path]) -> None:
        entry = self.entries[-1]
        entry |= {"after": after, "made": [str(p) for p in made]}
        if entry["names"] and path.is_file():
            entry["new"] = f"{len(self.entries) - 1}.new"
            values = top_values(path.read_bytes(), entry["names"])
            write_private(self.folder / entry["new"], json.dumps(values).encode())
        self._save()

    def keep_ours(self, record: dict | None, content: bytes | None) -> None:
        """What `aisync remove` knew about this file before the write. See `before.py`."""
        entry = self.entries[-1]
        entry["ours"] = record
        if content is not None:
            entry["ours_copy"] = f"{len(self.entries) - 1}.ours"
            write_private(self.folder / entry["ours_copy"], content)
        self._save()

    def ours(self, entry: dict) -> tuple[dict | None, bytes | None]:
        return entry.get("ours"), self.file(entry.get("ours_copy", ""))

    def remove(self) -> None:
        shutil.rmtree(self.folder)

    def drop(self, entry: dict) -> None:
        self.entries.remove(entry)
        self._save()

    def file(self, name: str) -> bytes | None:
        file = self.folder / name
        return file.read_bytes() if file.is_file() else None


def fingerprint_of(file: Path) -> str:
    """A hash of what is at a place: a link, a file, a folder, or nothing."""
    if file.is_symlink():
        return "link:" + os.readlink(file)
    if file.is_dir():
        return "folder"
    try:
        return hashlib.sha256(file.read_bytes()).hexdigest()
    except FileNotFoundError:
        return ""


def top_values(content: bytes, names: Iterable[str]) -> dict:
    try:
        data = parse(content.decode("utf-8-sig"), "json").data
    except (DocumentError, UnicodeDecodeError):
        raise SnapshotError("the live file does not parse") from None
    return {name: data[name] for name in names if name in data}


def list_snapshots(root: Path) -> list[Path]:
    if not root.is_dir():
        return []
    return sorted(f for f in root.iterdir() if (f / "manifest.json").is_file())
