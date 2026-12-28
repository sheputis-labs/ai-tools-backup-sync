"""`aisync remove`: bring back the state from before the first write of aisync."""

import difflib
import json
import os
import re
import subprocess
from collections.abc import Iterator, Mapping, MutableMapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from . import extensions
from .claude import marketplaces
from .connect import remove_folder
from .documents import DocumentError, parse
from .entries import alike, groups, is_group, list_in, main, same_frame, within
from .live import fingerprint_of, replace_file, still_there
from .policy import folded
from .secretcli import NEW_VAULT, WANTED
from .snapshots import SnapshotError, top_values
from .state import MISSING, copy, equal, lookup
from .sync import LONGEST_DIFF, Engine, Stopped, SyncError, _printable

STATE = (
    *("machine.toml", "synced.json", "synced-private.json", "approved.json", "copies.json"),
    *("marketplaces.json", WANTED, NEW_VAULT, "secret-names.json", "secret-values.json", "lock"),
    *("pending.json", "snapshots", "portable", "private", "portable.new", "private.new"),
    *("incoming", "before", "moved.json", "unsent.json"),
)
_PLUGIN = re.compile(r"[A-Za-z0-9][\w.-]*@[A-Za-z0-9][\w.-]*")
_MARKET = re.compile(r"[A-Za-z0-9][\w.-]*")


@dataclass
class Removal:
    engine: Engine
    kept: list[Path] = field(default_factory=list)
    problems: list[str] = field(default_factory=list)
    seen: dict[str, Any] = field(default_factory=dict)  # the content at the time of the plan

    def __post_init__(self) -> None:
        self.machine, self.store = self.engine.machine, self.engine.store
        self.say, self.before = self.engine.say, self.engine.before

    def run(self, *, yes: bool = False, keep_files: bool = False) -> list[str]:
        """Returns the problems. The state of aisync stays until there are none."""
        if not self.store.folder.is_dir():
            self.say("aisync has no state on this machine.")
            return []
        with self.engine.lock():
            files = [] if keep_files else self._changed()
            later = [path for path, how in files if how == "changed"]
            self._plan(files, keep_files)
            if later and not self.engine.interactive:
                raise Stopped("some files changed later. Run aisync remove in a terminal")
            self.engine._confirm("Remove all of this?", yes)
            # Two names can be one file in another case, so the earlier files come last.
            records = self.before.files
            for path, how in sorted(files, key=lambda f: records[str(f[0])]["kind"] != "absent"):
                try:
                    self._file(path, how)
                except (OSError, DocumentError, SnapshotError) as error:
                    reason = getattr(error, "strerror", None) or str(error)
                    self.problems.append(f"{path}: {reason}")
            if not keep_files:
                self._folders()
                self._plugins()
                self.engine._after_write(["herdr/config.toml"] if self._herdr(files) else [])
            for name in self.engine.secrets.forget_all():
                self.problems.append(f"the keychain did not delete {name}")
            if self.engine.secrets.keychain is None and self.engine.secrets.purposes:
                self.say("This session has no keychain. Use a session on the desktop.")
        if self.problems:
            self.say("Not complete:")
            for problem in self.problems:
                self.say(f"  {problem}")
            self.say("The state of aisync stays. Correct this, then run aisync remove again.")
            return self.problems
        self._state()
        self.say("aisync has no files and no secrets on this machine now.")
        self.say("To remove the program: uv tool uninstall ai-tools-backup-sync")
        return []

    # The plan.

    def _changed(self) -> list[tuple[Path, str]]:
        """Each file that aisync wrote and that is not in its first state."""
        result = []
        for name, entry in self.before.files.items():
            path, edited = Path(name), entry.get("edited", False)
            if entry["after"] is None and not edited and entry.get("writing") is None:
                continue  # the write failed, or an undo took it back
            now = self.seen[name] = self._content(path, entry)
            if entry.get("names"):
                was = self.before.values(entry, "old")
                if now is not None and equal(now, was):
                    continue
                ours = entry["after"] is not None and equal(now, self.before.values(entry, "new"))
            else:
                if now == entry["was"]:
                    continue
                ours = now == entry["after"]
            result.append((path, "ours" if ours and not edited else "changed"))
        return result

    def _content(self, path: Path, entry: Mapping) -> Any:
        if entry.get("names"):
            return self._now(path, entry)
        exact = not os.path.lexists(path) or still_there(path, self.machine.home)
        return fingerprint_of(path) if exact else ""  # this is a file with a newer name

    @staticmethod
    def _now(path: Path, entry: Mapping) -> dict | None:
        """None for a file that does not parse."""
        try:
            return top_values(path.read_bytes(), entry["names"]) if path.is_file() else {}
        except SnapshotError:
            return None

    def _plan(self, files: list[tuple[Path, str]], keep_files: bool) -> None:
        self.say("This removes aisync from this machine:")
        for path, how in files:
            entry = self.before.files[str(path)]
            if how == "changed":
                self.say(f"  ! {path}, holds changes that are not from aisync")
            elif entry.get("names"):
                self.say(f"  ~ {path}, only: {', '.join(entry['names'])}")
            elif entry["kind"] == "absent":
                self.say(f"  - {path}")
            else:
                self.say(f"  ~ {path}, the earlier file comes back")
        for name in [] if keep_files else self.before.plugins:
            self.say(f"  - the plugin {name}, with its downloads and its data")
        count = len(self.engine.secrets.purposes)
        if count:
            self.say(f"  - {count} secret values that aisync stored")
        self.say(f"  - the state of aisync in {self.store.folder}")
        if keep_files:
            self.say("All items stay in the folders of their tools.")

    def _herdr(self, files: list[tuple[Path, str]]) -> bool:
        return any(p.name == "config.toml" and p.parent.name == "herdr" for p, _ in files)

    # Files.

    def _file(self, path: Path, how: str) -> None:
        entry = self.before.files[str(path)]
        answer = "b" if how == "ours" else self._ask(path, entry)
        now, seen = self._content(path, entry), self.seen[str(path)]
        if now != seen and not (isinstance(seen, dict) and equal(now, seen)):
            raise OSError(0, "the file changed during the removal, so it stays as it is")
        if answer == "k":
            self.kept.append(path)
        elif entry.get("names"):
            new = self._side(entry, "new") if answer == "m" else None
            self._keys(path, entry, new, self._side(entry, "old"))
        elif answer == "m":
            self._keys(path, entry, self._side(entry, "new"), self._side(entry, "old"))
        else:
            self._bring_back(path, entry)

    def _bring_back(self, path: Path, entry: Mapping) -> None:
        if path.is_dir() and not path.is_symlink():
            raise IsADirectoryError(0, "a folder is at this place")
        if self._newer(path):
            self.say(f"  {path} does not come back, because your file has this name now, in")
            self.say("  upper or lower case")
            return
        if entry["kind"] == "file":
            content = self.before.content(f"{entry['number']}.old")
            if path.is_symlink():
                path.unlink()
            path.parent.mkdir(parents=True, exist_ok=True)
            replace_file(path, content, executable=bool(entry["mode"] & 0o100), private=False)
            os.chmod(path, entry["mode"])
            return
        path.unlink(missing_ok=True)
        if entry["kind"] == "link":
            path.parent.mkdir(parents=True, exist_ok=True)
            path.symlink_to(entry["link"])

    def _newer(self, path: Path) -> bool:
        """True if the disk has this file under a name in another case."""
        return os.path.lexists(path) and not still_there(path, self.machine.home)

    def _others(self, path: Path) -> list[Path]:
        names = (Path(n) for n in self.before.files)
        return [n for n in names if str(n) != str(path) and folded(str(n)) == folded(str(path))]

    def _side(self, entry: Mapping, side: str) -> MutableMapping[str, Any]:
        """The content before aisync, or the last content from aisync, as a table."""
        if entry.get("names"):
            return self.before.values(entry, side)
        if (side == "old" and entry["kind"] != "file") or (side == "new" and not entry["after"]):
            return {}
        content = self.before.content(f"{entry['number']}.{side}")
        return parse(content.decode("utf-8-sig"), entry["format"]).data

    def _keys(self, path: Path, entry: Mapping, written: Mapping | None, old: Mapping) -> None:
        """With `written`, take back only the values that aisync wrote and nobody changed."""
        if not path.is_file():
            if old:
                raise OSError(0, "the file is not there any more")
            return
        kind = "toml" if path.suffix == ".toml" else "json"
        document = parse(path.read_text("utf-8-sig"), kind)
        if written is None:
            for name in entry["names"]:
                document.data.pop(name, None)
                if name in old:
                    document.data[name] = old[name]
        else:
            for text in _take_back(document.data, written, old):
                self.say(f"  {path}: {text}")
        if not document.data and entry["kind"] == "absent":
            path.unlink()
            return
        mode = path.stat().st_mode & 0o777
        if mode == entry.get("mode", 0) & 0o700:
            mode = entry["mode"]  # aisync took the access of other users away
        replace_file(path, document.dump().encode(), executable=False, private=False)
        os.chmod(path, mode)

    def _ask(self, path: Path, entry: dict) -> str:
        entry["format"] = "toml" if path.suffix == ".toml" else "json"
        sides = self._tables(path, entry)
        self.say(f"\n{path} holds changes that are not from aisync.")
        renamed = any(map(self._newer, self._others(path)))
        sides = None if renamed else sides  # the earlier values are under the other name
        if sides:
            names = list(_differences(sides[1], sides[0]))
            self.say("  Changed: " + ", ".join(names[:20]) + (" ..." if len(names) > 20 else ""))
            if yours := _replaced(entry, *sides):
                self.say("  Another machine changed these values of yours, so they go away too:")
                self.say(f"    {', '.join(yours)}")
            self.say("    m  remove what aisync wrote, and keep your later changes")
        absent = entry["kind"] == "absent" and not renamed
        back = "delete the file" if absent else "bring back the earlier file"
        if entry.get("names"):
            back = "bring back the earlier values"
        self.say(f"    b  {back}, without your later changes")
        self.say("    k  keep the file as it is now")
        self.say("    d  show the difference. It can show a secret value")
        while True:
            answer = self.engine.ask("  > ").strip().lower()
            if answer == "d":
                self._difference(path, entry)
            elif answer in ("b", "k") or (answer == "m" and sides):
                return answer

    def _tables(self, path: Path, entry: Mapping) -> tuple[Mapping, Mapping] | None:
        """The content now and the last content from aisync, if both are tables."""
        if not path.is_file() or (path.suffix not in (".json", ".toml")):
            return None
        try:
            if entry.get("names"):
                now = top_values(path.read_bytes(), entry["names"])
            else:
                now = parse(path.read_text("utf-8-sig"), entry["format"]).data
            sides = now, self._side(entry, "new")
            self._side(entry, "old")
        except (DocumentError, SnapshotError, UnicodeDecodeError):
            return None
        return sides if all(isinstance(s, Mapping) for s in sides) else None

    def _difference(self, path: Path, entry: Mapping) -> None:
        """The earlier content and the content now, without the values that aisync stored."""
        if entry.get("names"):
            texts = [
                json.dumps(side, indent=2, ensure_ascii=False)
                for side in (self.before.values(entry, "old"), self._now(path, entry) or {})
            ]
        else:
            number = entry["number"]
            old = self.before.content(f"{number}.old") if entry["kind"] == "file" else b""
            now = path.read_bytes() if path.is_file() else b""
            texts = [side.decode("utf-8", "replace") for side in (old, now)]
        for name, value in self.engine.secrets.all().items():
            texts = [t.replace(value, f"({name})") for t in texts]
        first, last = (t.splitlines() for t in texts)
        lines = list(difflib.unified_diff(first, last, "before aisync", "now", lineterm="", n=2))
        for line in lines[:LONGEST_DIFF]:
            self.say(f"    {_printable(line)}")
        if len(lines) > LONGEST_DIFF:
            self.say(f"    ... {len(lines) - LONGEST_DIFF} more lines")

    def _folders(self) -> None:
        """Remove the folders that aisync made, if nothing else is in them."""
        made = {Path(p) for entry in self.before.files.values() for p in entry["made"]}
        for folder in sorted(made, key=lambda p: len(p.parts), reverse=True):
            if folder.is_symlink() or not folder.is_dir():
                continue
            if not any(folder.iterdir()):
                folder.rmdir()
            elif folder.parent.name in ("skills", extensions.FOLDER, "mods") and not any(
                p.is_relative_to(folder) for p in self.kept
            ):
                self.say(f"  {folder} stays, because it holds other files")

    # Plugins, secrets, and state.

    def _plugins(self) -> None:
        """Claude Code downloads the plugins that settings.json names, and keeps the copies."""
        root = extensions.claude_folder(self.machine)
        enabled = _enabled(root / "settings.json")
        gone = [p for p in self.before.plugins if _PLUGIN.fullmatch(p) and p not in enabled]
        installed = extensions.read_json(root / "plugins/installed_plugins.json")
        installed = installed.get("plugins") if isinstance(installed, Mapping) else None
        others = enabled | (set(installed) if isinstance(installed, Mapping) else set())
        # `foo@bar-baz` and `foo-bar@baz` use the same folder for their data.
        shared = {p.replace("@", "-") for p in others - set(gone)}
        for name in gone:
            plugin, _, market = name.rpartition("@")
            for folder in (
                root / "plugins/cache" / market / plugin,
                root / "plugins/data" / f"{plugin}-{market}",
            ):
                if folder.name in shared and folder.parent.name == "data":
                    self.say(f"  {folder} stays, because another plugin uses it")
                elif folder.is_dir() and not folder.is_symlink():
                    remove_folder(folder)
            parent = root / "plugins/cache" / market
            if parent.is_dir() and not parent.is_symlink() and not any(parent.iterdir()):
                parent.rmdir()
        declared = marketplaces(self.machine)
        known = _names(root / "plugins/known_marketplaces.json")
        for name in self.before.markets:
            if _MARKET.fullmatch(name) and name in known and name not in declared:
                self._forget_market(name)

    def _forget_market(self, name: str) -> None:
        program = self.machine.which("claude")
        command = ["plugin", "marketplace", "remove", name]
        if program:
            try:
                done = subprocess.run(
                    [program, *command],
                    capture_output=True,
                    stdin=subprocess.DEVNULL,
                    timeout=60,
                    check=False,
                )
                if done.returncode == 0:
                    return
            except (OSError, subprocess.TimeoutExpired):
                pass
        self.say(f"  To remove the marketplace {name}, run: claude {' '.join(command)}")

    def _state(self) -> None:
        folder = self.store.folder
        for name in STATE:
            path = folder / name
            if path.is_dir() and not path.is_symlink():
                remove_folder(path)
            else:
                path.unlink(missing_ok=True)
        for left in folder.glob(".aisync-*"):
            left.unlink()
        home = self.machine.home
        for place in (folder, *folder.parents):
            below = place != home and place.is_relative_to(home)
            if not below or any(place.iterdir()):
                break
            place.rmdir()
        if folder.is_dir():
            raise SyncError(f"{folder} holds other files, so the folder stays")


def _take_back(now: Any, written: Mapping, old: Mapping, path: tuple = ()) -> list[str]:
    """Take the values of aisync out of `now`. Returns a text for each later change."""
    said: list[str] = []
    for name in dict.fromkeys((*written, *old)):
        ours, first = written.get(name, MISSING), old.get(name, MISSING)
        value, place = now.get(name, MISSING), " > ".join((*path, name))
        stays = f"{place} has your later value, so it stays"
        if equal(ours, first):
            continue
        if equal(value, ours):
            _set(now, name, first)
        elif main(ours) and equal(main(value), main(ours)) and not main(first):
            # For example a status line with another `padding`: nothing works without its command.
            _set(now, name, first)
            said.append(f"{place} came with aisync, so it goes, and your later change of it too")
        elif isinstance(value, Mapping) and isinstance(ours, Mapping):
            if main(ours) and not equal(main(value), main(ours)):
                said.append(stays)  # with another command, all of it belongs to the user
                continue
            below = first if isinstance(first, Mapping) else {}
            said += _take_back(value, ours, below, (*path, name))
            if not value and first is MISSING:
                del now[name]
        elif isinstance(value, list) and _is_list(ours, first) and not main(now):
            before = first if isinstance(first, list) else []
            rest = _take_out(value, ours if isinstance(ours, list) else [], before)
            _set(now, name, rest if rest or first is not MISSING else MISSING)
            if any(not within(entry, before) for entry in rest):
                said.append(f"{place} has later entries of you, so they stay")
        elif value is not MISSING:
            said.append(stays)
    return said


def _is_list(ours: Any, first: Any) -> bool:
    """True also if aisync removed the complete list of the user."""
    return isinstance(ours, list) or (ours is MISSING and isinstance(first, list))


def _set(table: Any, name: str, value: Any) -> None:
    if value is MISSING:
        table.pop(name, None)
    else:
        table[name] = value


def _take_out(value: list, ours: list, first: list, *, restore: bool = True) -> list:
    """A list without the entries that aisync added, and with the ones that it removed."""
    result = []
    for entry in value:
        if is_group(entry):
            rest = _without(entry, ours, first)
        elif not any(alike(entry, e) for e in ours):
            rest = entry
        else:
            rest = next((e for e in first if alike(entry, e)), MISSING)
            if rest is not MISSING and not within(entry, ours):
                rest = entry  # with a later change of the user
        if rest is not MISSING:
            result.append(rest)
    if restore:
        known = [e for e in (*ours, *result) if not is_group(e)]
        single = [e for e in first if not is_group(e)]
        result += [copy(e) for e in single if not any(alike(e, k) for k in known)]
        _restore_groups(result, ours, first)
    return result


def _without(entry: Mapping, ours: list, first: list) -> Any:
    """A group such as `{"matcher": "Bash", "hooks": [...]}` can hold hooks of both sides."""
    rest, parts = copy(entry), [n for n in entry if isinstance(entry[n], (list, Mapping))]
    twin, below = (_group_like(entry, side) for side in (ours, first))
    for name in parts:
        if isinstance(entry[name], list):
            # The user can give a group another matcher, so all groups count.
            lists = [[x for e in side for x in list_in(e, name)] for side in (ours, first)]
            rest[name] = _take_out(entry[name], *lists, restore=False)
        elif twin:
            sides = [{name: side[name]} if name in side else {} for side in (twin, below)]
            _take_back(rest, sides[0], sides[1])
    gone = not equal(rest, entry) and not any(rest.get(n) for n in parts)
    return MISSING if gone else rest


def _group_like(entry: Mapping, side: list) -> dict:
    return next((g for g in groups(side).values() if same_frame(g, entry)), {})


def _restore_groups(result: list, ours: list, first: list) -> None:
    """Bring back what aisync removed from the groups of the user."""
    for group in groups(first).values():
        written, now = _group_like(group, ours), _group_like(group, result)
        lost: dict[str, Any] = {}
        for name, part in group.items():
            if isinstance(part, list):
                known = [*list_in(written, name), *list_in(now, name)]
                lost[name] = [e for e in part if not any(alike(e, k) for k in known)]
            elif isinstance(part, Mapping):
                there = {**written.get(name, {}), **now.get(name, {})}
                lost[name] = {k: v for k, v in part.items() if k not in there}
        if not any(lost.values()):
            continue
        place = next((e for e in result if is_group(e) and same_frame(e, group)), None)
        if place is None:
            result.append({**group, **lost})
            continue
        for name, part in lost.items():
            if isinstance(part, list):
                place[name] = [*place[name], *part]
            else:
                place[name].update(part)


def _replaced(entry: Mapping, now: Mapping, ours: Mapping) -> list[str]:
    """Names of the values of the user that a pull replaced, and that are still like that."""
    names = map(tuple, entry.get("yours", []))
    same = (n for n in names if equal(lookup(now, n), lookup(ours, n)))
    return [" > ".join(n) for n in same if lookup(now, n) is not MISSING]


def _differences(old: Any, new: Any, path: tuple = ()) -> Iterator[str]:
    """Names of the values that differ. A value itself can be a secret."""
    if isinstance(old, Mapping) and isinstance(new, Mapping):
        for name in dict.fromkeys((*old, *new)):
            yield from _differences(
                old.get(name, MISSING), new.get(name, MISSING), (*path, str(name))
            )
    elif not equal(old, new):
        yield " > ".join(path)


def _enabled(file: Path) -> set[str]:
    data = extensions.read_json(file)
    names = data.get("enabledPlugins") if isinstance(data, Mapping) else None
    return set(names) if isinstance(names, Mapping) else set()


def _names(file: Path) -> set[str]:
    data = extensions.read_json(file)
    return set(data) if isinstance(data, Mapping) else set()
