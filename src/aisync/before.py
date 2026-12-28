"""The state of this machine from before the first write of aisync, for `aisync remove`.

Snapshots are for `aisync undo`, and old ones go away. This record stays until the removal.
For each file it holds the first content and the last content that aisync wrote.
"""

import json
import os
from collections.abc import Iterable, Iterator, Mapping
from pathlib import Path
from typing import Any

from .documents import DocumentError, parse
from .entries import carry, within
from .private import write_private
from .snapshots import SnapshotError, fingerprint_of, top_values
from .state import MISSING, equal

FOLDER = "before"


class Before:
    def __init__(self, folder: Path):
        self.folder = folder
        self.load()

    def load(self) -> None:
        self.files: dict[str, dict] = {}
        self.plugins: list[str] = []  # names that aisync added to settings.json
        self.markets: list[str] = []
        self._live: dict[str, Mapping[str, Any] | None] = {}  # tables just before a write
        file = self.folder / "manifest.json"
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
        self.look(path)
        entry = self.files.get(str(path))
        if entry is None or (entry["after"] is None and not entry.get("edited")):
            # Nothing from aisync is in the file: no write, or a write that failed or was undone.
            number = entry["number"] if entry else len(self.files)
            made = entry["made"] if entry else []
            fresh: dict[str, Any] = {"number": number, "kind": "absent", "was": was}
            fresh |= {"after": None, "made": made}
            entry = fresh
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
            more = top_values(path.read_bytes(), new) if path.is_file() else {}
            self._keep(f"{entry['number']}.old", json.dumps(old | more).encode())
            if entry["after"] is not None:
                ours = self.values(entry, "new") | more
                self._keep(f"{entry['number']}.new", json.dumps(ours).encode())
            known += new
        entry["writing"] = was  # until the write is complete
        self._live[str(path)] = self._table(path, entry)
        self.save()

    def look(self, path: Path) -> None:
        """Before a write or an undo: notice what the user changed after the last write.

        `aisync remove` must not take such a change for content of aisync.
        """
        entry = self.files.get(str(path))
        if entry is None:
            return
        if entry["after"] is None:
            # After a crash, nobody knows if the content is from aisync or from the user.
            if entry.get("writing") not in (None, fingerprint_of(path)):
                entry["edited"] = True
            return
        table = self._live[str(path)] = self._table(path, entry)
        if entry.get("names"):
            same = table is not None and equal(table, self.values(entry, "new"))
        else:
            same = fingerprint_of(path) == entry["after"]
        entry["edited"] = entry.get("edited", False) or not same

    def _table(self, path: Path, entry: Mapping[str, Any]) -> Mapping[str, Any] | None:
        """The content as data. None for text, and for a file that does not parse."""
        if path.is_symlink() or not path.is_file():
            return {}
        try:
            if entry.get("names"):
                return top_values(path.read_bytes(), entry["names"])
            return parse(path.read_text("utf-8-sig"), path.suffix[1:]).data
        except (SnapshotError, DocumentError, UnicodeDecodeError, OSError):
            return None

    def wrote(self, path: Path, after: str, made: Iterable[Path] = ()) -> None:
        """After a write."""
        entry = self.files.get(str(path))
        if entry is None:
            return
        entry.pop("writing", None)
        entry["after"] = after
        entry["made"] += [str(p) for p in made if str(p) not in entry["made"]]
        if entry.get("edited"):
            self._add_ours(path, entry)
        elif path.is_file() and not path.is_symlink():
            content = path.read_bytes()
            if entry.get("names"):
                content = json.dumps(top_values(content, entry["names"])).encode()
            self._keep(f"{entry['number']}.new", content)
        self.save()

    def failed(self, path: Path) -> None:
        """After an error. If the file did not change, nothing from aisync is in it."""
        entry = self.files.get(str(path))
        if entry is not None and entry.get("writing") == fingerprint_of(path):
            del entry["writing"]
            self.save()

    def known(self, path: Path) -> tuple[dict, bytes | None]:
        """What this record says about a file just before a write, for an undo."""
        entry = self.files[str(path)]
        file = self.folder / f"{entry['number']}.new"
        content = file.read_bytes() if entry["after"] is not None and file.is_file() else None
        return {"after": entry["after"], "edited": entry.get("edited", False)}, content

    def undone(self, path: Path, known: tuple[dict | None, bytes | None]) -> None:
        """The file has its content from before the write again, so this record goes back too."""
        entry, (record, content) = self.files.get(str(path)), known
        if entry is None:
            return
        entry.pop("writing", None)
        # A snapshot of an older version has no record. Then nobody knows what is from aisync.
        entry |= record or {"after": fingerprint_of(path), "edited": True}
        if record and content is not None:
            self._keep(f"{entry['number']}.new", content)
        elif record:
            (self.folder / f"{entry['number']}.new").unlink(missing_ok=True)
        self.save()

    def _add_ours(self, path: Path, entry: dict[str, Any]) -> None:
        """The file holds changes of the user, so only this write joins the content of aisync."""
        before, after = self._live.get(str(path)), self._table(path, entry)
        name = f"{entry['number']}.new"
        if before is None or after is None or not (self.folder / name).is_file():
            return
        if entry.get("names"):
            ours = self.values(entry, "new")
            self._note(entry, before, after, ours, self.values(entry, "old"))
            carry(ours, before, after)
            self._keep(name, json.dumps(ours).encode())
        else:
            try:
                document = parse(self.content(name).decode("utf-8-sig"), path.suffix[1:])
                old = self.content(f"{entry['number']}.old") if entry["kind"] == "file" else b""
                first = parse(old.decode("utf-8-sig"), path.suffix[1:]).data if old else {}
            except (DocumentError, UnicodeDecodeError):
                return  # not a table, so `aisync remove` asks about the complete file
            self._note(entry, before, after, document.data, first)
            carry(document.data, before, after)
            self._keep(name, document.dump().encode())

    @staticmethod
    def _note(
        entry: dict[str, Any], before: Mapping, after: Mapping, ours: Any, first: Any
    ) -> None:
        """Keep the names of the values of the user that this write replaced."""
        known = entry.get("yours", [])
        names = map(list, replaced(before, after, ours, first))
        entry["yours"] = known + [n for n in names if n not in known]

    def values(self, entry: Mapping[str, Any], side: str) -> dict:
        """The top-level keys of a file that also holds account data."""
        return json.loads(self.content(f"{entry['number']}.{side}"))


def replaced(
    before: Mapping, after: Mapping, ours: Any, first: Any, place: tuple[str, ...] = ()
) -> Iterator[tuple[str, ...]]:
    """Places where a write replaced a value that the user added after the first write.

    `ours` is the content of aisync, and `first` is the content before aisync. A value in one of
    them is not lost with a removal.
    """
    ours, first = (side if isinstance(side, Mapping) else {} for side in (ours, first))
    for name, old in before.items():
        new, known = after.get(name, MISSING), [s.get(name, MISSING) for s in (ours, first)]
        if new is MISSING or equal(old, new):
            continue
        if isinstance(old, Mapping) and isinstance(new, Mapping):
            yield from replaced(old, new, known[0], known[1], (*place, str(name)))
        elif isinstance(old, list) and isinstance(new, list):
            lists = [new, *(k for k in known if isinstance(k, list))]
            gone = [e for e in old if not any(within(e, entries) for entries in lists)]
            if gone and any(not within(e, old) for e in new):
                yield (*place, str(name))
        elif not any(equal(old, k) for k in known):
            yield (*place, str(name))
