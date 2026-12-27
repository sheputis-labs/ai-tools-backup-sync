"""The state of this machine from before the first write of aisync, for `aisync remove`.

Snapshots are for `aisync undo`, and old ones go away. This record stays until the removal.
For each file it holds the first content and the last content that aisync wrote.
"""

import json
import os
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any

from .private import write_private
from .snapshots import SnapshotError, top_values

FOLDER = "before"


class Before:
    def __init__(self, folder: Path):
        self.folder = folder
        self.files: dict[str, dict] = {}
        self.plugins: list[str] = []  # names that aisync added to settings.json
        self.markets: list[str] = []
        file = folder / "manifest.json"
        if not file.is_file():
            return
        try:
            data = json.loads(file.read_text("utf-8"))
            self.files = dict(data["files"])
            self.plugins, self.markets = list(data["plugins"]), list(data["markets"])
        except (OSError, ValueError, KeyError, TypeError):
            raise SnapshotError("the record of the first state is damaged") from None

    def save(self) -> None:
        data = {
            "files": self.files,
            "plugins": self.plugins,
            "markets": self.markets,
        }
        text = json.dumps(data, ensure_ascii=False, indent=1)
        write_private(self.folder / "manifest.json", text.encode())

    def _keep(self, name: str, content: bytes) -> str:
        write_private(self.folder / name, content)
        return name

    def content(self, name: str) -> bytes:
        try:
            return (self.folder / name).read_bytes()
        except OSError:
            raise SnapshotError("the record of the first state is damaged") from None

    def record(self, path: Path, names: Iterable[str], was: str) -> None:
        """Before a write. Only the first write of a file or of a top-level key counts.

        `names` limits the record to these keys, for a file that also holds account data.
        """
        entry = self.files.get(str(path))
        if entry is None:
            number = len(self.files)
            entry = {"number": number, "kind": "absent", "was": was, "after": None, "made": []}
            if path.is_symlink():
                entry |= {"kind": "link", "link": os.readlink(path)}
            elif path.is_file():
                entry |= {"kind": "file", "mode": path.stat().st_mode & 0o777}
                if not names:
                    self._keep(f"{number}.old", path.read_bytes())
            self.files[str(path)] = entry
        if names:
            known = entry.setdefault("names", [])
            new = [n for n in names if n not in known]
            old = json.loads(self.content(f"{entry['number']}.old")) if known else {}
            if path.is_file():
                old |= top_values(path.read_bytes(), new)
            self._keep(f"{entry['number']}.old", json.dumps(old).encode())
            known += new
        self.save()

    def wrote(self, path: Path, after: str, made: Iterable[Path] = ()) -> None:
        """After a write, or after an undo."""
        entry = self.files.get(str(path))
        if entry is None:
            return
        entry["after"] = after
        entry["made"] += [str(p) for p in made if str(p) not in entry["made"]]
        if path.is_file() and not path.is_symlink():
            content = path.read_bytes()
            if entry.get("names"):
                content = json.dumps(top_values(content, entry["names"])).encode()
            self._keep(f"{entry['number']}.new", content)
        self.save()

    def values(self, entry: Mapping[str, Any], side: str) -> dict:
        """The top-level keys of a file that also holds account data."""
        return json.loads(self.content(f"{entry['number']}.{side}"))
