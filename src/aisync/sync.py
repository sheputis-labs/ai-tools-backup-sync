"""Status, diff, push, pull, and undo."""

import difflib
import json
import os
import shlex
import subprocess
import tempfile
from collections.abc import Callable, Iterable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from . import secretcli
from .analysis import Report, analyze
from .checks import programs_of
from .content import Piece
from .documents import parse
from .findings import Finding, Severity
from .inventory import collect
from .live import (
    Local,
    Values,
    WriteError,
    Writer,
    always_hold,
    capture,
    digest,
    execute,
    fingerprint_of,
    links_from_copies,
    rendered,
    replace_file,
    unknown_values,
)
from .machine import Machine
from .merge import Conflict, Merged, merge3, merge_text
from .model import Item, SyncClass
from .policy import label, unit_needs_approval, unit_of
from .private import write_private
from .remote import Remote
from .repository import BehindError, Repository
from .secrets import SHORTEST_ANYWHERE, Scanner
from .secretstore import SecretStore
from .snapshots import Snapshot, list_snapshots, top_values
from .state import MISSING, Address, Blob, State, covers, equal, is_data
from .store import Store
from .variables import VariableError

MOST_DELETIONS = 5
RULES = "aisync.toml"
LONGEST_DIFF = 80


class SyncError(RuntimeError):
    pass


class Stopped(SyncError):
    """The user said no, or a question needs a terminal."""


def no_push() -> None:
    raise SyncError(
        "a push needs a check that the repository is private. "
        "This version does not have the check yet"
    )


@dataclass
class View:
    """All sides at one moment."""

    report: Report
    values: Values
    local: Local
    base: State
    remote: Remote
    merged: Merged


@dataclass
class Result:
    written: list[Address] = field(default_factory=list)
    left: dict[Address, str] = field(default_factory=dict)  # unit and the reason


@dataclass
class Engine:
    machine: Machine
    store: Store
    secrets: SecretStore
    interactive: bool = False
    ask: Callable[[str], str] = input
    ask_hidden: Callable[[str], str] = secretcli.hidden
    say: Callable[[str], None] = print
    guard: Callable[[], None] = no_push  # stops a push to a repository that is not private
    scan: Scanner | None = None

    def __post_init__(self) -> None:
        self.repository = Repository(self.store.portable)
        self.synced_file = self.store.folder / "synced.json"
        self.approved_file = self.store.folder / "approved.json"
        self.copies_file = self.store.folder / "copies.json"
        self.snapshots = self.store.folder / "snapshots"

    # Shared steps.

    @contextmanager
    def lock(self) -> Iterator[None]:
        self.store.folder.mkdir(parents=True, exist_ok=True, mode=0o700)
        with (self.store.folder / "lock").open("a+b") as stream:
            try:
                _lock(stream)
            except OSError:
                raise SyncError("another run of aisync is active") from None
            yield

    def _connected(self) -> None:
        if not self.repository.connected:
            raise SyncError("no repository is connected to this machine")

    def _base(self) -> State:
        if not self.synced_file.is_file():
            return State()
        return State.load(self.synced_file.read_bytes())

    def _json(self, file: Path) -> dict:
        try:
            return json.loads(file.read_text("utf-8"))
        except FileNotFoundError:
            return {}
        except ValueError:
            raise SyncError(f"{file.name} is damaged") from None

    def _rules(self) -> None:
        """Take the rules of the repository in memory. The file changes later."""
        head, remote = (self.repository.tree(c) for c in self._commits())
        self.store.merge_shared(head.get(RULES, b""), remote.get(RULES, b""))

    def _commits(self) -> tuple[str, str]:
        return self.repository.head, self.repository.remote_head

    def view(self, *, keep: str, hold: Callable[[Finding], bool] = always_hold) -> View:
        tree = {}
        if self.repository.connected:
            tree = self.repository.tree(self.repository.remote_head)
            self._rules()
        known = self.secrets.all()
        report = analyze(self.machine, self.store, known=known, scan=self.scan)
        # The live value wins over the stored one.
        known |= {s.name: s.value for s in report.secrets}
        values = Values.of(self.machine, self.store, known)
        remote = Remote(tree, self.machine, self.store)
        base = self._base()
        local = capture(
            self.machine, self.store, report, values, hold=hold, known_flags=remote.state
        )
        links_from_copies(self.machine, local, self._json(self.copies_file), base)
        for tool in local.missing:
            if keep == "local":  # a pull brings everything back
                base.take(State(), (tool, ()))
            else:
                local.held[tool, ()] = "has no folder on this machine"
        for area in local.held:
            local.state.take(base, area)
        return View(
            report, values, local, base, remote, merge3(base, local.state, remote.state, keep=keep)
        )

    def _plan(self, title: str, before: State, after: State, units: Iterable[Address]) -> None:
        units = list(units)
        if units:
            self.say(title)
        for unit in units:
            old, new = (list(s.under(unit)) for s in (before, after))
            sign = "+" if not old else ("-" if not new else "~")
            self.say(f"  {sign} {label(unit)}")

    def _confirm(self, question: str, yes: bool) -> None:
        if yes:
            return
        if not self.interactive:
            raise Stopped("nothing changed. Use --yes to accept the plan without a terminal")
        if not self._agrees(question):
            raise Stopped("nothing changed")

    def _agrees(self, question: str) -> bool:
        return self.ask(f"{question} [y/N] ").strip().lower() == "y"

    # Status and diff.

    def status(self) -> None:
        view = self.view(keep="local")
        if not self.repository.connected:
            self.say("No repository is connected. All items below exist only on this machine.")
        else:
            time = self.repository.last_fetch
            self.say(f"Last fetch: {time:%Y-%m-%d %H:%M}" if time else "Last fetch: never")
        merged = view.merged
        incoming = [u for u in units(merged.incoming) if view.local.reason(u) is None]
        self._plan("To push:", view.remote.state, merged.state, units(merged.outgoing))
        self._plan("To pull:", view.local.state, merged.state, incoming)
        if merged.conflicts:
            self.say("Conflicts:")
        for unit in units(c.address for c in merged.conflicts):
            self.say(f"  ! {label(unit)}")
        report = view.report
        self.say(
            f"{len(report.undecided)} undecided, {len(report.local_only)} stay local and have "
            f"no backup, {len(report.of(Severity.BLOCK))} blocked, "
            f"{len(report.of(Severity.WARN))} warnings. Details: aisync check"
        )
        for address, reason in view.remote.refused:
            self.say(f"  refused from the repository: {label(address)}, {reason}")

    def diff(self, name: str = "") -> bool:
        view = self.view(keep="local")
        found = False
        conflicts = [c.address for c in view.merged.conflicts]
        changes = (
            ("this machine", view.merged.outgoing, view.local.state),
            ("the repository", view.merged.incoming, view.remote.state),
            (
                "this machine, conflict",
                conflicts,
                view.local.state,
            ),
            (
                "the repository, conflict",
                conflicts,
                view.remote.state,
            ),
        )
        for side, addresses, state in changes:
            for unit in units(addresses):
                if name and not label(unit).startswith(name):
                    continue
                found = True
                self.say(f"{label(unit)}: change of {side}")
                self._show(view.base, state, unit, view.report)
        return found

    def _show(self, old: State, new: State, unit: Address, report: Report) -> None:
        """Live content can hold a secret that only the complete scan finds."""
        if report.scan_error:
            self.say(f"    not shown, because the secret scan is not complete: {report.scan_error}")
            return
        self._lines(old, new, unit)

    def _lines(self, old: State, new: State, unit: Address) -> None:
        before, after = dict(old.under(unit)), dict(new.under(unit))
        for file in dict.fromkeys((*before, *after)):
            sides = [_text(s.get(file, MISSING)).splitlines() for s in (before, after)]
            lines = list(difflib.unified_diff(*sides, "before", "after", lineterm="", n=2))[2:]
            if len(before) + len(after) > 2:
                self.say(f"    {file}")
            for line in lines[:LONGEST_DIFF]:
                self.say(f"    {_printable(line)}")
            if len(lines) > LONGEST_DIFF:
                self.say(f"    ... {len(lines) - LONGEST_DIFF} more lines")

    # Pull.

    def pull(self, *, yes: bool = False, dry_run: bool = False) -> Result:
        self._connected()
        with self.lock():
            self.repository.fetch()
            self._ask_variables(dry_run)
            view = self.view(keep="local")
            result = Result()
            target, base = view.merged.state, view.remote.state.clone()
            wanted = units(view.merged.incoming)
            for unit in list(wanted):
                reason = view.local.reason(unit) or self._not_installed(unit)
                if reason:
                    wanted.remove(unit)
                    self._leave(result, view, target, base, unit, reason)
            conflicts = view.merged.conflicts
            self._plan("Changes on this machine:", view.local.state, target, wanted)
            for conflict in conflicts:
                self.say(f"  ! {label(conflict.address)}: changed on both sides")
            self._programs(view, target, wanted)
            if dry_run:
                return result
            if wanted or conflicts:
                self._confirm("Apply this plan?", yes)
            for conflict in conflicts:
                self._resolve(conflict, view, result, target, base, wanted)
            self._get_secrets(view, target, wanted)
            for unit in list(wanted):
                reason = self._unready(view, target, unit) or self._refused(view, target, unit)
                if reason:
                    wanted.remove(unit)
                    self._leave(result, view, target, base, unit, reason)
            self._write(view, target, base, wanted, result)
            write_private(self.synced_file, base.dump())
            self.repository.advance()
            self.store.save()
            self._report(result)
            return result

    def _leave(self, result, view: View, target: State, base: State, unit: Address, reason) -> None:
        """This unit stays as it is, so the next pull offers it again."""
        target.take(view.local.state, unit)
        base.take(view.base, unit)
        if reason:
            result.left[unit] = reason

    def _not_installed(self, unit: Address) -> str:
        tool = unit[0].split("/")[0]
        if tool != "claude" and tool in self._missing_tools:
            return "its program is not on this machine"
        return ""

    @property
    def _missing_tools(self) -> set[str]:
        missing = {name for name, items in collect(self.machine).items() if items is None}
        return {name for name in missing if self.machine.which(name) is None}

    def _ask_variables(self, dry_run: bool) -> None:
        self._rules()
        known = self.store.variables()
        for name in [n for n, value in known.items() if not value]:
            if not self.interactive or dry_run:
                continue
            folder = self.ask(f"Folder on this machine for the variable {name} (empty to skip): ")
            if folder.strip():
                try:
                    self.store.set_variable(name, folder.strip())
                    Values.of(self.machine, self.store, {})
                except VariableError as error:
                    self.store.local.variables.pop(name)
                    self.say(f"  {error}")

    def _get_secrets(self, view: View, target: State, wanted: list[Address]) -> None:
        need: dict[str, list[str]] = {}
        for unit in wanted:
            for name in sorted(unknown_values(target, unit, view.values)[0]):
                need.setdefault(name, []).append(label(unit))
        if need and self.interactive:
            secretcli.fill(self.store, self.secrets, self.ask_hidden, self.say, need)
            view.values.secrets = self.secrets.all() | dict(view.values.secrets)

    def _unready(self, view: View, target: State, unit: Address) -> str:
        secrets, variables = unknown_values(target, unit, view.values)
        if secrets:
            return f"needs {', '.join(sorted(secrets))}. Run: aisync secrets fill, then pull again"
        if variables:
            return f"needs a folder for {', '.join(sorted(variables))}. Pull again in a terminal"
        return ""

    def _refused(self, view: View, target: State, unit: Address) -> str:
        """Ask before code reaches this machine. `--yes` does not count here."""
        if not unit_needs_approval(target, unit):
            return ""
        approved = self._json(self.approved_file)
        mark = digest(rendered(target, unit, view.values).encode())
        if mark in approved.get(label(unit), []):
            return ""
        if not self.interactive:
            return "can run code, and needs your approval in a terminal"
        self.say(f"\n{label(unit)} can run code or change what an agent can do:")
        self._lines(view.local.state if not view.report.scan_error else State(), target, unit)
        if not self._agrees("  Write it on this machine?"):
            return "not approved"
        self._approve(label(unit), mark)
        return ""

    def _approve(self, name: str, mark: str) -> None:
        approved = self._json(self.approved_file)
        approved[name] = [*(m for m in approved.get(name, []) if m != mark), mark][-20:]
        write_private(self.approved_file, json.dumps(approved, indent=1).encode())

    def _resolve(self, conflict: Conflict, view, result, target, base, wanted) -> None:
        unit, address = unit_of(conflict.address), conflict.address
        if not self.interactive:
            base.take(view.base, address)
            result.left[address] = "changed on both sides. Pull in a terminal to decide"
            return
        self.say(f"\n{label(address)} has two versions:")
        old, new = State(), State()
        old.put(address, conflict.local)
        new.put(address, conflict.remote)
        self.say("    - this machine    + repository")
        self._show(old, new, address, view.report)
        for text in (
            "l  keep this machine",
            "r  take the repository",
            "e  edit",
            "s  decide later",
        ):
            self.say(f"    {text}")
        answer = ""
        while answer not in ("l", "r", "e", "s"):
            answer = self.ask("  > ").strip().lower()
        value = conflict.remote if answer == "r" else None
        if answer == "e":
            value = self._edit(conflict)
        if answer == "s" or (answer == "e" and value is None):
            base.take(view.base, address)
            result.left[address] = "not decided"
        elif answer != "l":
            target.put(address, value)
            if unit not in wanted and not equal(value, conflict.local):
                wanted.append(unit)

    def _edit(self, conflict: Conflict) -> Any:
        """Edit both versions in an editor. The live file never sees conflict marks."""
        sides = (conflict.base, conflict.local, conflict.remote)
        if any(isinstance(s, Blob) and (s.text is None or s.link) for s in sides):
            self.say("  This is not a text file.")
            return None
        text, _ = merge_text(*(_text(s) for s in sides))
        suffix = Path(conflict.address[0]).suffix
        with tempfile.TemporaryDirectory(dir=self.store.folder) as folder:
            file = Path(folder, "merge" + (".json" if is_data(conflict.address[0]) else suffix))
            file.write_text(text, encoding="utf-8", newline="\n")
            default = "notepad" if os.name == "nt" else "vi"
            editor = os.environ.get("VISUAL") or os.environ.get("EDITOR") or default
            subprocess.run([*shlex.split(editor, posix=os.name != "nt"), str(file)], check=False)
            text = file.read_text("utf-8").replace("\r\n", "\n")
        if any(line.startswith(("<<<<<<< ", ">>>>>>> ")) for line in text.splitlines()):
            self.say("  The text still has conflict marks.")
            return None
        if not is_data(conflict.address[0]):
            flags = [s.executable for s in sides[1:] if isinstance(s, Blob)]
            return Blob(text.encode(), any(flags))
        try:
            return json.loads(text) if text.strip() else MISSING
        except ValueError:
            self.say("  The text is not valid JSON.")
            return None

    def _write(self, view: View, target: State, base: State, wanted, result: Result) -> None:
        files: dict[str, list[Address]] = {}
        old = view.local.state
        for unit in wanted:
            for file in {f for s in (old, target) for f, _ in s.under(unit)}:
                if equal(old.get((file, unit[1])), target.get((file, unit[1]))):
                    continue
                files.setdefault(file, []).append((file, unit[1]))
        if not files:
            return
        synced = self.synced_file.read_bytes() if self.synced_file.is_file() else b""
        snapshot = Snapshot.begin(self.snapshots, {"synced.json": synced} if synced else {})
        copies = self._json(self.copies_file)
        writer = Writer(self.machine, view.local, target, view.values)
        # A setting can name a script, so files come first. Deletions come last.
        order = sorted(files, key=lambda f: (target.get((f, ())) is MISSING, is_data(f), f))
        for file in order:
            addresses = list(view_addresses(view.merged, file, files[file]))
            try:
                execute(writer.plan(file, addresses or files[file]), snapshot, copies)
                result.written += files[file]
            except WriteError as error:
                for address in files[file]:
                    self._leave(result, view, target, base, address, str(error))
        write_private(self.copies_file, json.dumps(copies, indent=1).encode())
        self._after_write(files)

    def _after_write(self, files: Iterable[str]) -> None:
        program = self.machine.which("herdr")
        if not program or "herdr/config.toml" not in files:
            return
        steps = (
            (["config", "check"], "Herdr finds an error in its configuration. Run: aisync undo"),
            (["server", "reload-config"], "Herdr did not load the new configuration. Restart it"),
        )
        for args, problem in steps:
            command = [program, *args]
            try:
                done = subprocess.run(command, capture_output=True, timeout=20, check=False)
            except (OSError, subprocess.TimeoutExpired):
                return
            if done.returncode:
                self.say(problem)
                return

    def _programs(self, view: View, target: State, wanted: list[Address]) -> None:
        for unit in wanted:
            for file, value in target.under(unit):
                if isinstance(value, Blob) and value.text is not None:
                    tool, _, path = file.partition("/")
                    item = Item(tool, path, SyncClass.SYNC)
                    needs = programs_of(item, [Piece(item, value.text)], [])
                    missing = sorted(p for p in needs if self.machine.which(p) is None)
                    if missing:
                        self.say(f"    {file} needs {', '.join(missing)}, which is not installed")

    def _report(self, result: Result) -> None:
        self.say(f"{len(result.written)} changes written.")
        for address, reason in result.left.items():
            self.say(f"  left as it is: {label(address)}: {reason}")

    # Push.

    def push(self, *, yes: bool = False, dry_run: bool = False) -> Result:
        self._connected()
        with self.lock():
            if not dry_run:
                self.guard()
            self.repository.fetch()
            if self.repository.head != self.repository.remote_head:
                raise BehindError
            # Without a terminal nobody can agree to a warning, so it stops its item.
            levels = {Severity.BLOCK} if self.interactive else {Severity.BLOCK, Severity.WARN}
            view = self.view(keep="remote", hold=lambda f: f.severity in levels)
            if view.report.scan_error:
                raise SyncError(f"the secret scan is not complete: {view.report.scan_error}")
            result = Result()
            changed = units(view.merged.outgoing)
            self._plan("Changes in the repository:", view.remote.state, view.merged.state, changed)
            for area, reason in view.local.held.items():
                if any(True for _ in view.remote.state.under(area)) or reason not in _QUIET:
                    self.say(f"  not sent: {label(area)}: {reason}")
            for conflict in view.merged.conflicts:
                self.say(f"  ! {label(conflict.address)}: changed on both sides. Run: aisync pull")
            warnings = view.report.of(Severity.WARN)
            if self.interactive and warnings:
                self.say(f"{len(warnings)} warnings. Details: aisync check")
            old_tree = dict(view.remote.tree)
            if not changed and old_tree.get(RULES, b"") == self.store.shared_text():
                self.say("Nothing to push.")
                return result
            deleted = [u for u in changed if not any(True for _ in view.merged.state.under(u))]
            if dry_run:
                return result
            if len(deleted) > MOST_DELETIONS:
                self.say(f"This push deletes {len(deleted)} items on all your machines.")
                if not self.interactive or not self._agrees("Is this correct?"):
                    raise Stopped("nothing changed, because the push deletes many items")
            self._confirm("Push this plan?", yes)
            self._publish(view, changed)
            result.written = changed
            self.say(f"{len(changed)} changes pushed.")
            return result

    def _publish(self, view: View, changed: list[Address]) -> None:
        old_tree = dict(view.remote.tree)
        tree = view.remote.update(view.merged.state)
        tree[RULES] = self.store.shared_text()
        self._last_check(old_tree, tree, view.values)
        for secret in view.report.secrets:
            if self.secrets.get(secret.name) != secret.value:
                self.secrets.put(secret.name, secret.value, secret.purpose)
        self.store.save()
        rules = self.store.shared_text()
        try:
            self.repository.publish(tree, f"Update {len(changed)} items")
        finally:
            # The clone can go back to the last fetch, but the rules of the user stay.
            write_private(self.store.portable / RULES, rules)
        base = view.merged.state
        for address in (*view.merged.incoming, *(c.address for c in view.merged.conflicts)):
            base.take(view.base, address)
        for area in view.local.held:
            base.take(view.base, area)
        write_private(self.synced_file, base.dump())
        for unit in changed:
            if unit_needs_approval(view.local.state, unit):
                mark = digest(rendered(view.local.state, unit, view.values).encode())
                self._approve(label(unit), mark)

    def _last_check(self, old: dict, new: dict, values: Values) -> None:
        """No stored secret is in a file that the push sends."""
        secrets = [v.encode() for v in values.secrets.values() if len(v) >= SHORTEST_ANYWHERE]
        for name, content in new.items():
            if old.get(name) != content and any(s in content for s in secrets):
                raise SyncError(f"{name} would hold a secret, so nothing was pushed")

    # Undo.

    def undo(self) -> list[str]:
        with self.lock():
            found = list_snapshots(self.snapshots)
            if not found:
                raise SyncError("there is no snapshot")
            snapshot = Snapshot.load(found[-1])
            self.say("This brings back the files from before the last write:")
            for entry in snapshot.entries:
                self.say(f"  {entry['path']}")
            self._confirm("Bring them back?", False)
            kept = []
            for entry in reversed(list(snapshot.entries)):
                if self._restore(snapshot, entry):
                    snapshot.drop(entry)
                else:
                    kept.append(entry["path"])
            if kept:
                self.say("Not changed: " + ", ".join(kept))
                return kept
            synced = snapshot.file("synced.json")
            if synced is None:
                self.synced_file.unlink(missing_ok=True)
            else:
                write_private(self.synced_file, synced)
            snapshot.remove()
            self.say("Done. The next pull offers the same changes again.")
            return kept

    def _restore(self, snapshot: Snapshot, entry: dict) -> bool:
        path = Path(entry["path"])
        if entry["after"] is None:
            return True  # the write did not happen
        if entry["names"] and path.is_file():
            return self._restore_keys(snapshot, entry, path)
        now = fingerprint_of(path)
        if now != entry["after"] and not self._agrees(f"  {path} changed since. Replace it?"):
            return False
        if entry["kind"] == "file":
            path.parent.mkdir(parents=True, exist_ok=True)
            content = snapshot.file(entry["copy"]) or b""
            if path.is_symlink():
                path.unlink()
            replace_file(path, content, executable=bool(entry["mode"] & 0o100), private=False)
            os.chmod(path, entry["mode"])
        else:
            if path.is_symlink() or path.exists():
                path.unlink()
            if entry["kind"] == "link":
                path.symlink_to(entry["link"])
        for folder in map(Path, entry.get("made", [])):
            if entry["kind"] == "absent" and folder.is_dir() and not any(folder.iterdir()):
                folder.rmdir()
        return True

    def _restore_keys(self, snapshot: Snapshot, entry: dict, path: Path) -> bool:
        """The other keys of this file belong to the tool and changed since."""
        old = json.loads(snapshot.file(entry.get("copy", "")) or b"{}")
        new = json.loads(snapshot.file(entry.get("new", "")) or b"{}")
        now = top_values(path.read_bytes(), entry["names"])
        question = f"  {path} has other values since. Replace them?"
        if not equal(now, new) and not self._agrees(question):
            return False
        document = parse(path.read_text("utf-8-sig"), "json")
        for name in entry["names"]:
            document.data.pop(name, None)
            if name in old:
                document.data[name] = old[name]
        replace_file(path, document.dump().encode(), executable=False, private=True)
        return True


_QUIET = {
    "stays local on this machine",
    "never syncs from this machine",
    "is installed by its own program",
}


def units(addresses: Iterable[Address]) -> list[Address]:
    return list(dict.fromkeys(unit_of(a) for a in addresses))


def view_addresses(merged: Merged, file: str, wanted: Iterable[Address]) -> Iterator[Address]:
    """The exact keys that changed, so that the write leaves all others alone."""
    changed = (*merged.incoming, *(c.address for c in merged.conflicts))
    for address in changed:
        if address[0] == file and any(covers(w, address) for w in wanted):
            yield address


def _text(value: Any) -> str:
    if value is MISSING:
        return ""
    if isinstance(value, Blob):
        if value.link:
            return f"link to {value.link}"
        return "(binary file)" if value.text is None else value.text
    return json.dumps(value, indent=2, ensure_ascii=False, default=str) + "\n"


def _printable(line: str) -> str:
    """Content of a repository must not control the terminal."""
    return "".join(c if c.isprintable() or c == "\t" else "\N{REPLACEMENT CHARACTER}" for c in line)


def _lock(stream) -> None:
    if os.name == "nt":
        import msvcrt

        stream.seek(0)
        msvcrt.locking(stream.fileno(), msvcrt.LK_NBLCK, 1)
    else:
        import fcntl

        fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
