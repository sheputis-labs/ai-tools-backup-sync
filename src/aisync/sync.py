"""Status, diff, push, pull, and undo."""

import difflib
import itertools
import json
import os
import re
import shlex
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable, Collection, Iterable, Iterator, Mapping, Sequence
from contextlib import contextmanager, suppress
from dataclasses import dataclass, field, replace
from functools import partial
from pathlib import Path
from typing import Any
from uuid import uuid4

from . import extensions, secretcli
from . import vault as vaults
from .analysis import Report, analyze, arriving, tool_versions
from .archive import VAULT, Archive, decrypt, is_encrypted, unpack
from .before import FOLDER, Before
from .checks import BUNDLED_FONTS, front_matter, older, programs_of, server_id
from .claude import EVERYWHERE, HERDR_INSTALL, marketplaces
from .connect import GUEST, check_repository
from .content import Piece, pieces
from .documents import numbers, parse, readable, strings
from .findings import Finding, Severity
from .fonts import named_fonts
from .github import GitHub
from .herdr import app_fonts
from .inventory import TOOLS, collect, locate
from .live import (
    ACCOUNT,
    IN_THE_WAY,
    NO_CLASS,
    Local,
    Values,
    Write,
    WriteError,
    Writer,
    always_hold,
    as_shown,
    capture,
    digest,
    execute,
    fingerprint_of,
    keep_names,
    links_from_copies,
    rendered,
    replace_file,
    still_there,
    unknown_values,
)
from .machine import Machine
from .managed import OFFICIAL
from .merge import Conflict, Merged, merge3, merge_text, whole_folders
from .model import Item, SyncClass, counted
from .policy import (
    GROUPS,
    default_class,
    folded,
    group_of,
    label,
    spelled,
    spelling,
    takes_guard_away,
    unit_needs_approval,
    unit_of,
)
from .private import write_private
from .remote import Remote
from .repository import BehindError, Repository, Tree
from .secrets import (
    SHORTEST_ANYWHERE,
    Other,
    Scanner,
    Secret,
    earlier_texts,
    first_name,
    needed,
    new_names,
    plain_now,
    renamed_lines,
    replaced_names,
    texts_of,
)
from .secretstore import SecretStore
from .sides import FULL, IN_PRIVATE, Side, units
from .snapshots import Snapshot, list_snapshots, top_values
from .state import MISSING, SHARED_FILES, Address, Blob, State, covers, equal, is_data
from .store import SYNCED, WAITS, Decision, Profile, Store, rules_kind
from .variables import VariableError, map_strings

MOST_LINES = 2000  # that left one repository, for a push of the other one
MOST_DELETIONS = 5
# Programs that configurations often call. A profile names those that the machine does not have.
COMMON = (
    *("bash", "bat", "bun", "cargo", "claude", "curl", "deno", "docker", "eza", "fd", "fzf", "gh"),
    *("git", "go", "herdr", "jq", "node", "npm", "npx", "perl", "pnpm", "pwsh", "python3", "rg"),
    *("ruby", "tmux", "uv", "uvx", "wget", "yarn"),
)
MOST_NAMES = 20
NO_FOLDER = "has no folder on this machine, so its items stay as they are"
# A warning about another machine does not say that this item is wrong.
ADVICE = {"version"}
HELD = "held-secret"  # the ID of a finding
RULES = "aisync.toml"
LONGEST_DIFF = 80
PATIENCE = 10  # seconds that a command waits for another run, for example a fetch


class SyncError(RuntimeError):
    pass


class Stopped(SyncError):
    """The user said no, or a question needs a terminal."""


@dataclass
class View:
    """All sides at one moment."""

    report: Report
    values: Values
    local: Local
    base: State
    remote: Remote
    merged: Merged
    side: Side
    freed: dict[str, str]  # the old and the new names of values that this machine stored
    archive: bool = False  # the remote side is an archive, and not the repository


@dataclass
class Result:
    written: list[Address] = field(default_factory=list)
    left: dict[Address, str] = field(default_factory=dict)  # unit and the reason
    absent: dict[str, int] = field(default_factory=dict)  # items for a tool that is not here


@dataclass
class Engine:
    machine: Machine
    store: Store
    secrets: SecretStore
    interactive: bool = False
    ask: Callable[[str], str] = input
    ask_hidden: Callable[[str], str] = secretcli.hidden
    say: Callable[[str], None] = print
    guard: Callable[[bool], None] | None = None  # replaces the check on GitHub in tests
    scan: Scanner | None = None
    private: bool = False  # the engine for the private repository
    run: str = field(default_factory=lambda: uuid4().hex)  # joins the snapshots of one command
    vault: bytes = b""  # the vault of an archive
    again: str = "pull again"  # what the user can do for an item that waits
    programs: set[str] = field(default_factory=set)  # new items need them, and they are missing
    guided: bool = False  # `aisync setup` lists the next steps itself

    def __post_init__(self) -> None:
        # Names and content of a repository must not control the terminal.
        say, ask = self.say, self.ask
        self.say = lambda text: say(clean(text))
        self.ask = lambda text: ask(clean(text))
        self.stopped: dict[Address, str] = {}  # items that a problem held back
        self.kind = "private" if self.private else "portable"
        self.folder = self.store.private if self.private else self.store.portable
        connection = self.store.connections.get(self.kind)
        access = None
        if connection and connection.account:
            access = partial(GitHub(connection.account).git_environment, connection.url)
        self.repository = Repository(self.folder, access)
        self.synced_file = self.store.folder / SYNCED[self.kind]
        self.approved_file = self.store.folder / "approved.json"
        self.copies_file = self.store.folder / "copies.json"
        self.moved_file = self.store.folder / "moved.json"
        self.snapshots = self.store.folder / "snapshots"
        self.before = Before(self.store.folder / FOLDER)
        self._show_anyway: bool | None = None
        self.pending_file = self.store.folder / "pending.json"

    # Shared steps.

    @contextmanager
    def lock(self) -> Iterator[None]:
        self.store.folder.mkdir(parents=True, exist_ok=True, mode=0o700)
        with (self.store.folder / "lock").open("a+b") as stream:
            end = time.monotonic() + PATIENCE
            while True:
                try:
                    _lock(stream)
                    break
                except OSError:
                    if time.monotonic() > end:
                        raise SyncError("another run of aisync is active") from None
                    time.sleep(0.1)
            self._refresh()
            self._recover()
            yield

    def _refresh(self) -> None:
        """Another run can end while this one waits. Its decisions count, for example that a file
        stays on this machine."""
        before = self.store.connections.get(self.kind)
        self.store.refresh(self.machine)
        if self.store.connections.get(self.kind) != before:
            raise SyncError("another run of aisync changed the connection. Run the command again")
        self.before.load()
        self.secrets.load()

    def _connected(self) -> None:
        if self.store.guest:
            raise SyncError(f"{GUEST}. To get newer items, run: aisync setup SOURCE")
        if not self.repository.connected:
            raise SyncError("no repository is connected to this machine")

    def _check(self, *, writing: bool) -> None:
        if self.guard:
            self.guard(writing)
        else:
            connection = self.store.connections.get(self.kind)
            check_repository(connection, writing=writing, say=self.say)

    def last_synced(self, *, setup: bool = False) -> State:
        """Without a repository, the file is the record of the last `aisync setup`."""
        if not self.synced_file.is_file() or not (setup or self.repository.connected):
            return State()
        return State.load(self.synced_file.read_bytes())

    def _moved(self) -> State:
        """Items that left one repository of this machine, and that the other one does not have
        yet. Their portable text tells where a secret is."""
        return State.load(self.moved_file.read_bytes()) if self.moved_file.is_file() else State()

    def _their_state(self) -> State:
        """The last synced state of the other repository of this machine."""
        state = replace(self, private=not self.private).last_synced()
        moved = self._moved()
        for unit in units(moved.leaves()):
            if not any(True for _ in state.under(unit)):
                state.take(moved, unit)
        return state

    def facts(self, side: Side | None = None, base: State | None = None) -> dict[str, Any]:
        """What the analysis must know about the repositories of this machine. Then each command
        gives a secret the same name."""
        tree = self.newest()
        side = side or Side.of(self.private, self.machine, self.store, self._private_tree())
        base = base or self.last_synced()
        layers = (side.layers(), side.place, base.names())
        remote = Remote(tree, self.machine, self.store, *layers)
        return self._facts(side, base, tree, remote)

    def _facts(self, side: Side, base: State, tree: Tree, remote: Remote) -> dict[str, Any]:
        trees = (tree, replace(self, private=not self.private).newest())
        theirs = replace(side, private=not side.private, full=False)
        return {
            "base": base,
            "theirs": theirs.mine if self.store.connections.get("private") else lambda _: False,
            "other": Other(
                base=self._their_state(),
                names=_names_in(*trees),
                remote=remote.state,
                unsent=set(self.secrets.unsent),
            ),
        }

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
        texts = head.get(RULES, b""), remote.get(RULES, b"")
        if self.private:
            self.store.opted = self.store.join(self.store.opted, *texts)
        else:
            self.store.shared = self.store.join(self.store.shared, *texts)

    def _rules_text(self) -> bytes:
        rules = self.store.opted if self.private else self.store.shared
        return self.store.rules_text(rules, self.kind)

    def newest(self) -> Tree:
        """The content of this repository at the last fetch."""
        if not self.repository.connected:
            return {}
        return self.repository.tree(self.repository.remote_head)

    def _private_tree(self) -> Tree:
        other = Repository(self.store.private)
        return other.tree(other.remote_head) if other.connected else {}

    def _commits(self) -> tuple[str, str]:
        return self.repository.head, self.repository.remote_head

    def view(
        self,
        *,
        keep: str,
        hold: Callable[[Finding], bool] = always_hold,
        side: Side | None = None,
        source: Tree | None = None,
        setup: bool = False,
    ) -> View:
        """`source` is the content of an archive, in place of the repository."""
        tree = source or {}
        if source is None and self.repository.connected:
            tree = self.repository.tree(self.repository.remote_head)
            self._rules()
        side = side or Side.of(self.private, self.machine, self.store, self._private_tree())
        known = self.secrets.all()
        base = State() if source is not None and not setup else self.last_synced(setup=setup)
        layers = (side.layers(), side.place, base.names())
        remote = Remote(tree, self.machine, self.store, *layers)
        facts = self._facts(side, base, tree, remote)
        freed = {} if source is not None else self._free_names(known, tree, remote.state, facts)
        facts["other"].freed = freed
        report = analyze(
            self.machine,
            self.store,
            known=known,
            scan=self.scan,
            profiles=() if self.private else self.store.profiles(),
            which=self.machine.which,
            mine=side.mine,
            portable=not self.private,
            **facts,
        )
        # The live value wins over the stored one.
        known |= {s.name: s.value for s in report.secrets}
        # If two names have one value, a text gets the last one, and other machines know that one.
        waiting = {freed.get(name, name) for name in facts["other"].unsent} - facts["other"].names
        known = dict(sorted(known.items(), key=lambda entry: entry[0] not in waiting))
        values = Values.of(self.machine, self.store, known)
        local = capture(
            self.machine,
            self.store,
            report,
            values,
            hold=hold,
            known_flags=remote.state,
            side=side,
        )
        _follow_names(base, local.state, remote.state)
        keep_names(local.state, base, known, facts["other"].base, remote.state)
        links_from_copies(self.machine, local, self._json(self.copies_file), base)
        for tool in local.missing:
            if keep == "local":  # a pull brings everything back
                base.take(State(), (tool, ()))
            else:
                local.held[tool, ()] = NO_FOLDER
        self._still_here(local, base)
        for area in local.held:
            local.state.take(base, area)
        if "claude" not in local.missing and not side.full:
            self._self_made(local, base, keep)
        merged = merge3(base, local.state, remote.state, keep=keep)
        sides = {"local": local.state, "remote": remote.state}
        whole_folders(merged, base, sides, keep, unit_of)
        for unit in side.orphans(remote.state) if source is None else ():
            if keep == "local":
                local.held[unit] = "is no longer opted in"
            else:
                merged.state.take(State(), unit)
                merged.outgoing.append(unit)
        archive = source is not None
        return View(report, values, local, base, remote, merged, side, freed, archive)

    def _free_names(
        self, known: dict[str, str], tree: Tree, remote: State, facts: Mapping[str, Any]
    ) -> dict[str, str]:
        """Another machine can take a name that this machine stored and did not send. Then the
        value here gets another name, or a pull writes it at the place of the other secret.
        Returns the old and the new names."""
        freed: dict[str, str] = {}
        names, unsent = facts["other"].names, self.secrets.unsent
        earlier = new_names(facts["base"], remote) if unsent else {}
        for name, noted in unsent.items():
            if name not in known or name not in names:
                continue
            if earlier.get(noted["earlier"]) == name:
                continue  # both machines gave this name to the earlier value of one secret
            places = [
                (file, tuple(key)) for kind, file, key in noted["places"] if kind == self.kind
            ]
            there = [p for p in places if any(name in needed(t) for t in texts_of(remote, p))]
            if there and self._has_at(known[name], there, known.values()):
                continue  # the push arrived, or both machines have this item
            if places or not noted["places"] or name in _names_in(tree):
                others = (f"{first_name(name)}_{number}" for number in itertools.count(2))
                freed[name] = next(n for n in others if n not in known and n not in names)
                known[freed[name]] = known.pop(name)
        return freed

    def _has_at(self, value: str, places: Sequence[Address], known: Iterable[str]) -> bool:
        """True if this machine has the value at one of these places now. After a push that did
        not arrive, the user can change the text there. A `known` value can contain this one."""
        longer = "|".join(re.escape(v) for v in known if value in v and v != value)
        for item in (i for group in collect(self.machine).values() for i in group or ()):
            area = (item.file, item.key)
            if any(covers(area, place) or covers(place, area) for place in places):
                for piece in pieces(self.machine, item):
                    file = f"{item.file}/{piece.file}" if piece.file else item.file
                    here = any(covers(place, (file, piece.key)) for place in places)
                    if here and value in (re.sub(longer, "", piece.text) if longer else piece.text):
                        return True
        return False

    def _store_names(self, view: View) -> None:
        """Do in the store what `_free_names` found."""
        for old, new in view.freed.items():
            self.secrets.rename(old, new)
            self.say(
                f"Another machine uses the name {old}. This machine stored its value as {new}."
            )
        if self.secrets.unsent:
            self.secrets.sent(_names_in(view.remote.tree))

    def _store_earlier(self, view: View) -> None:
        """Another machine changed a password, and gave its old one a new name. This machine can
        have the old one at another place, or in the same text beside its own new password. Then
        its value belongs to the new name too, or that text gets the new password later."""
        moved, live = _moved_lines(view), view.values.secrets
        for old, new in new_names(view.base, view.remote.state).items():
            if self.secrets.get(new) is not None:
                continue
            if view.report.earlier.get(old) == new:
                for secret in (s for s in view.report.secrets if s.name in (old, new)):
                    self._store(secret)  # the earlier value comes first
                continue
            value = self.secrets.get(old)
            # With a new value here, the line that moved has the new one.
            if old in moved and value and value == live.get(old):
                self.secrets.put(new, value, self.secrets.purposes.get(old, ""))
                live = view.values.secrets = {**live, new: value}

    def _still_here(self, local: Local, base: State) -> None:
        """A file that aisync cannot read, or that no setting names now, is not deleted."""
        damaged = extensions.damaged(self.machine)
        for file in base.files:
            tool, _, path = file.partition("/")
            if path.startswith(extensions.AREA) and path.split("/")[1] in damaged:
                continue  # the complete plugin is held
            if file in local.state.files or tool in local.missing or local.reason((file, ())):
                continue
            if path.startswith("~/") and tool not in local.broken:
                continue  # the setting that named the file is gone, so the repository can drop it
            if any(covers((d, ()), (file, ())) for d in local.default):
                continue
            place = locate(self.machine, Item(tool, path, SyncClass.SYNC))
            if still_there(place, self.machine.home):
                local.held[file, ()] = "is on this machine, but aisync cannot read it as an item"

    def _self_made(self, local: Local, base: State, keep: str) -> None:
        """Claude Code deletes old mods. That is not a decision of the user, so the copy in
        the repository stays, and a pull brings it back as a plugin of this machine."""

        def places(name: str) -> tuple[Address, ...]:
            # The entries in settings.json belong to the portable repository.
            unit, switch = extensions.unit(name), extensions.switch(name)
            return (unit,) if self.private else (unit, switch)

        damaged = extensions.damaged(self.machine) - extensions.names_in(local.state)
        for name in damaged & extensions.names_in(base):
            for address in places(name):
                local.held[address] = "has a plugin.json that aisync cannot read"
                local.stopped.add(address)
                local.state.take(base, address)
        known = extensions.names_in(local.state) | extensions.listed(self.machine) | damaged
        for name in sorted(extensions.names_in(base) - known):
            if local.reason(extensions.unit(name)):
                continue
            for address in places(name):
                if keep == "local":
                    base.take(State(), address)
                    base.take(State(), extensions.MARKET_ADDRESS)
                else:
                    local.held[address] = "is no longer on this machine. A pull brings it back"
                    local.state.take(base, address)
        if not self.private:
            extensions.declare(local.state, self.machine)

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
        if self.store.guest:
            self.say("This machine is in guest mode. Nothing leaves it.")
        elif not self.repository.connected:
            self.say("No repository is connected. All items below exist only on this machine.")
            self.say("To connect one, run: aisync init")
        else:
            last = self.repository.last_fetch
            self.say(f"Last fetch: {last:%Y-%m-%d %H:%M}" if last else "Last fetch: never")
        merged, changes = view.merged, self.changes(view)
        self._plan("To push:", view.remote.state, merged.state, changes["push"])
        self._plan("To pull:", view.local.state, merged.state, changes["pull"])
        if changes["conflicts"]:
            self.say("Conflicts:")
        for unit in changes["conflicts"]:
            self.say(f"  ! {label(unit)}")
        if not self.private:
            self._counts(view.report)
        roles = self.store.local.roles
        rules = self.store.opted if self.private else self.store.shared
        for choice in rules.choices:
            if choice.role and choice.role not in roles:
                name = label((choice.item, choice.key))
                self.say(f"  only for machines with the role {choice.role}: {name}")
        self._skipped(view)
        self._say_refused(view)

    def _say_refused(self, view: View) -> None:
        for address, reason in view.remote.refused:
            self.say(f"  refused from the repository: {label(address)}, {reason}")
        for name, stored in sorted(view.remote.stored.items()):
            self.say(f"  the folder has two names in the repository: {stored} is {name} here")

    def changes(self, view: View) -> dict[str, list[Address]]:
        merged = view.merged
        return {
            "push": [] if self.store.guest else units(merged.outgoing),
            "pull": [u for u in units(merged.incoming) if view.local.reason(u) is None],
            "conflicts": units(c.address for c in merged.conflicts),
        }

    def summary(self) -> dict[str, Any]:
        """The status for a program. It holds names and counts, and never a value."""
        view = self.view(keep="local")
        last, report = self.repository.last_fetch, view.report
        result = {
            "kind": self.kind,
            "connected": self.repository.connected,
            "guest": self.store.guest,
            "last_fetch": last.astimezone().isoformat(timespec="seconds") if last else None,
        }
        for name, found in self.changes(view).items():
            result[name] = [_printable(label(unit)) for unit in found]
        if not self.private:
            result |= {
                "undecided": [_printable(item.place) for item in report.undecided],
                "blocked": len(report.of(Severity.BLOCK)),
                "warnings": len(report.of(Severity.WARN)),
            }
        return result

    def fetch(self) -> None:
        """Only for the notice. The lock keeps a pull or a push from a half-new state."""
        if self.repository.connected and not self.store.guest:
            with self.lock():
                self._check(writing=False)
                self.repository.limit = 30
                self.repository.fetch()

    def _counts(self, report: Report) -> None:
        backed_up = "private" in self.store.connections
        local = [
            i
            for i in report.local_only
            if not backed_up or i.cls is not SyncClass.MACHINE or i.key[:1] == ("hooks",)
        ]
        self.say(
            f"{len(report.undecided)} undecided, {len(report.of(Severity.BLOCK))} blocked, "
            f"{counted(len(report.of(Severity.WARN)), 'warning')}. Details: aisync check"
        )
        for item in report.undecided[:MOST_NAMES]:
            self.say(f"  undecided: {item.place}" + (f" ({item.note})" if item.note else ""))
        if len(report.undecided) > MOST_NAMES:
            self.say(f"  ... {len(report.undecided) - MOST_NAMES} more")
        if report.undecided:
            self.say("To decide, run: aisync resolve")
        self.say(f"Local, with no backup: {counted(len(local), 'item')}. List: aisync inventory")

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
        if report.scan_error and not self._agrees_to_show(report.scan_error):
            self.say(f"    not shown, because the secret scan is not complete: {report.scan_error}")
            return
        self._lines(old, new, unit)

    def _agrees_to_show(self, error: str) -> bool:
        """A guest often has no gitleaks, and must still see what the question is about."""
        if self._show_anyway is None:
            question = f"    {error}, so the text can show a secret of this machine. Show it?"
            self._show_anyway = self.interactive and self._agrees(question)
        return self._show_anyway

    def _skipped(self, view: View) -> None:
        for file, names in view.remote.skipped.items():
            keys = [n.rpartition(":")[2] for n in names]
            more = f", and {len(keys) - 5} more" if len(keys) > 5 else ""
            self.say(f"  {file}: this system does not get {', '.join(keys[:5])}{more}")
            self.say("    These keys use Cmd. To map them, run on the Mac: aisync resolve")

    def _lines(self, old: State, new: State, unit: Address, *, whole: bool = False) -> None:
        """`whole` shows everything, because the user decides about code."""
        before, after = dict(old.under(unit)), dict(new.under(unit))
        for file in dict.fromkeys((*before, *after)):
            blobs = [s.get(file, MISSING) for s in (before, after)]
            old_text, new_text = (_text(b, whole=whole).splitlines() for b in blobs)
            can_run = [isinstance(b, Blob) and b.executable for b in blobs]
            changes = difflib.unified_diff(old_text, new_text, "before", "after", lineterm="", n=2)
            lines = list(changes)[2:]
            if len(before) + len(after) > 2:
                self.say(f"    {file}")
            if can_run[0] != can_run[1] and blobs[1] is not MISSING:
                self.say(f"    {file} {'can run as a program' if can_run[1] else 'cannot run'}")
            for line in lines if whole else lines[:LONGEST_DIFF]:
                self.say(f"    {_printable(line)}")
            if len(lines) > LONGEST_DIFF and not whole:
                self.say(f"    ... {len(lines) - LONGEST_DIFF} more lines")

    # Pull.

    def pull(self, *, yes: bool = False, dry_run: bool = False, only: Sequence[str] = ()) -> Result:
        self._connected()
        with self.lock():
            self._check(writing=False)
            self.repository.fetch()
            vault = self._join_vault() if self.private and not dry_run else None
            self._ask_variables(dry_run)
            first = not self.synced_file.is_file()
            view = self.view(keep="local")
            if not dry_run:
                self._store_names(view)
                self._store_earlier(view)
            result, base = self._apply(view, yes, dry_run, only)
            if dry_run:
                return result
            self._keep_written(view, result.written)
            self._note_moved(view, base, [], pushed=False)
            write_private(self.synced_file, base.dump())
            # The vault goes first. After a stop here, an old vault must not look like a change.
            if vault:
                write_private(self.folder / VAULT, vault)
            self.repository.advance()
            if vault:
                write_private(self.folder / VAULT, vault)  # git wrote its own version
            self._confirm_written(result)
            self._save()
            self._report(result)
            waiting = [i for i in view.report.undecided if i.note == WAITS]
            if waiting:
                count = counted(len(waiting), "item")
                self.say(f"Another machine syncs {count} that this machine keeps local.")
            for file in sorted(self.store.named):
                self.say(f"  {file} stays here, because a setting that arrived can name it.")
            if waiting or self.store.named:
                self.say("To decide, run: aisync resolve")
            if first and not self.private:
                self._first_steps()
            return result

    def _confirm_written(self, result: Result) -> None:
        """The user accepted these items in the plan, so there is no second question. An item
        that belongs to an account by default still waits."""
        for choice in (*self.store.shared.choices, *self.store.opted.choices):
            area = (choice.item, choice.key)
            hit = any(covers(area, u) or covers(u, area) for u in result.written)
            agreed = self.private or default_class(area) is not SyncClass.ACCOUNT
            if hit and choice.cls is SyncClass.SYNC and agreed:
                self.store.confirmed.add(area)

    def _first_steps(self) -> None:
        """What a new machine still needs. aisync never copies a sign-in."""
        if self.guided:
            return
        if collect(self.machine)["claude"] is not None:
            self.say("Sign in to Claude Code: start claude, and follow its steps.")
        if step := self.integration():
            self.say(step)

    def integration(self) -> str:
        """Herdr installs its own hook in Claude Code, so aisync never copies it."""
        items = collect(self.machine)["claude"]
        managed = any(i.cls is SyncClass.REINSTALL for i in items or ())
        if items is None or managed or not self.machine.which("herdr"):
            return ""
        return f"For the Herdr integration, run: {HERDR_INSTALL}"

    def _apply(
        self, view: View, yes: bool, dry_run: bool, only: Sequence[str]
    ) -> tuple[Result, State]:
        """Bring the remote side to this machine. Returns the new last synced version."""
        result = Result()
        target, base = view.merged.state, view.remote.state.clone()
        wanted = units(view.merged.incoming)
        clashes = [unit_of(c.address) for c in view.merged.conflicts]
        known = units([*view.remote.state.leaves(), *view.local.state.leaves()])
        for name in (n for n in only if n not in GROUPS):
            if not any(_selected(u, [name]) for u in known):
                raise SyncError(f"there is no item and no group with the name {name}")
        selected = _selection(view.remote.state, [*wanted, *clashes], only)
        writer = Writer(self.machine, view.local, target, view.values)
        for unit in list(wanted):
            chosen = unit in selected
            if chosen and unit[0].split("/")[1] == "~" and target.get(unit) is MISSING:
                # The file is outside the folder of the tool, so aisync never deletes it.
                self.say(f"  {label(unit)}: the repository dropped it. The file stays here.")
                wanted.remove(unit)
                target.take(view.local.state, unit)
                continue
            reason = ""
            if chosen:
                reason = (
                    view.local.reason(unit)
                    or self._not_allowed(view, target, unit)
                    or writer.source_of_plugin(unit)
                )
                tool = unit[0].split("/")[0]
                if not reason and tool != "claude" and tool in self._missing_tools:
                    result.absent[tool] = result.absent.get(tool, 0) + 1
                    wanted.remove(unit)
                    self._leave(result, view, target, base, unit, "")
                    continue
            if reason or not chosen:
                wanted.remove(unit)
                self._leave(result, view, target, base, unit, reason)
        self._leave_twins(result, view, target, base, wanted)
        conflicts = []
        for conflict in view.merged.conflicts:
            if unit_of(conflict.address) in selected:
                conflicts.append(conflict)
            else:
                base.take(view.base, conflict.address)
        self._plan("Changes on this machine:", view.local.state, target, wanted)
        for conflict in conflicts:
            self.say(f"  ! {label(conflict.address)}: changed on both sides")
        self._skipped(view)
        self._say_refused(view)
        self._programs(view, target, wanted)
        self._company(view, target, [*wanted, *(u for u in clashes if u in selected)])
        if dry_run:
            self._say_absent(result)
            return result, base
        if wanted or conflicts:
            self._confirm("Apply this plan?", yes)
        self._same_answer = ""
        for conflict in conflicts:
            self._resolve(conflict, view, result, target, base, wanted)
        open_ = [c.address for c in conflicts if c.address in result.left]
        for unit in units(open_):
            here = [(name, ()) for name in self._renamed_here(view, unit).values()]
            renamed = self._other_names(view, unit, open_) or any(a in open_ for a in here)
            if unit in wanted and renamed:
                wanted.remove(unit)  # its new name does not arrive, so all its files stay
                self._leave(result, view, target, base, unit, "not decided")
        decided = [c.address for c in conflicts if c.address not in result.left]
        decided = [a for a in decided if target.get(a) is not MISSING]
        kept = {u: self._keep_name(view, target, wanted, u, decided) for u in units(decided)}
        for unit in (u for u in units(decided) if u not in units(open_)):
            self._take_name(view, target, wanted, unit, decided)
        self._leave_twins(result, view, target, base, wanted, resolved=True)
        self._get_secrets(view, target, wanted)
        wanted.sort(key=lambda u: is_data(u[0]))  # a setting can depend on a file
        for unit in list(wanted):
            reason = (
                self._unready(view, target, unit)
                or self._no_plugin(target, unit)
                or self._no_script(view, target, unit, result)
                or (IN_THE_WAY if any(map(writer.in_the_way, _files(target, unit))) else "")
                or self._refused(view, target, unit)
            )
            if reason:
                wanted.remove(unit)
                self._leave(result, view, target, base, unit, reason)
        # The old name of an item stays until its new name in another case can arrive.
        held = {folded(file) for file, key in result.left if not key}
        for unit in [u for u in wanted if not u[1]]:
            gone = not any(True for _ in view.remote.state.under(unit))
            if gone and folded(unit[0]) in held:
                wanted.remove(unit)
                self._leave(result, view, target, base, unit, "its new name did not arrive")
        market = extensions.MARKET_ADDRESS
        if market in wanted and target.get(market) is MISSING and extensions.names_in(target):
            wanted.remove(market)  # a plugin of this machine stays, and it needs the entry
            self._leave(result, view, target, base, market, "a plugin here needs it")
        self._keep_replaced(view, wanted)
        before = self._sent_files()
        # After a stop during the write, the next command finds the named files with this record.
        pending = {"sent": sorted(before), "coming": sorted({file for file, _ in wanted})}
        write_private(self.pending_file, json.dumps(pending).encode())
        self._write(view, writer, base, wanted, result)
        for unit, others in kept.items():
            complete = not any(covers(unit, address) for address in result.left)
            for other, name in others.items():
                if not complete:  # then the name in the repository stays too
                    base.take(view.base, other)
                    result.left[other] = "another item has this name in upper or lower case"
                elif self.repository.connected:
                    self.say(f"The next push gives {label(other)} the name {label(name)} again.")
        for unit in units(result.written):
            self._mark_current(target, unit, view.values)
        self._hold_named(writer, before, result)
        return result, base

    def _sent_files(self) -> set[str]:
        groups = collect(self.machine).values()
        items = (i for group in groups for i in self.store.apply(group or []))
        return {i.file for i in items if i.cls is SyncClass.SYNC and not i.key}

    def _leave_twins(self, result, view: View, target, base, wanted, *, resolved=False) -> None:
        """On macOS and Windows, two names that differ only in case are one file."""
        if self.machine.os not in ("macos", "windows"):
            return
        # Before the answer to a conflict, nobody knows if the old name stays.
        open_ = set() if resolved else {c.address[0] for c in view.merged.conflicts}
        for unit in _twins(target, wanted, open_, view.local.state.names()):
            wanted.remove(unit)
            reason = "another item has this name in upper or lower case"
            self._leave(result, view, target, base, unit, reason)

    def _other_names(self, view: View, unit: Address, decided: Sequence[Address]) -> dict[str, str]:
        """Files of the repository that this machine has under a name in another case. On macOS
        and Windows, the two names are one file. Inside of the unit, only the files count that
        the user decided about."""
        if unit[1] or self.machine.os not in ("macos", "windows"):
            return {}
        here, place = spelling(view.local.state.names()), (folded(unit[0]), ())
        result = {}
        for file in sorted(view.remote.state.names()):
            name = spelled(file, here) if covers(place, (folded(file), ())) else file
            if name != file and (unit_of((file, ())) != unit or (name, ()) in decided):
                result[file] = name
        return result

    def _renamed_here(self, view: View, unit: Address) -> dict[str, str]:
        """The files of an item that got a name in another case on this machine, each with its
        name in the repository."""
        if unit[1]:
            return {}
        here, base, place = view.local.state.names(), view.base.names(), (folded(unit[0]), ())
        there = spelling(view.remote.state.names())
        files = (f for f in sorted(here - base) if covers(place, (folded(f), ())))
        names = {file: spelled(file, there) for file in files}
        return {file: name for file, name in names.items() if name not in here}

    def _take_name(
        self, view: View, target: State, wanted: list[Address], unit: Address, decided
    ) -> None:
        """This machine renamed the item, and the user took the version of the repository. So
        the item gets the name of the repository, and the other files in it stay."""
        names = self._renamed_here(view, unit)
        if not any((name, ()) in decided for name in names.values()):
            return
        for file, name in names.items():
            if target.get((name, ())) is MISSING:
                target.put((name, ()), view.local.state.get((file, ())))
            target.put((file, ()), MISSING)
            wanted += [u for u in (unit_of((file, ())), unit) if u not in wanted]

    def _keep_name(
        self, view: View, target: State, wanted: list[Address], unit: Address, decided
    ) -> dict[Address, Address]:
        """The repository has this item, or a file of it, under a name in another case, and the
        user keeps the version of this machine. So the next push brings the name of this machine
        back. Returns the other names and the names of this machine."""
        crowded = view.remote.crowded
        if any(covers((place, ()), (folded(unit[0]), ())) for place in crowded):
            return {}  # the repository has both names
        result: dict[Address, Address] = {}
        for file, name in self._other_names(view, unit, decided).items():
            if target.get((name, ())) is MISSING:  # the user did not decide about this file
                target.put((name, ()), view.remote.state.get((file, ())))
            target.put((file, ()), MISSING)
            other = unit_of((file, ()))
            if other == unit:
                result[file, ()] = (name, ())
                continue
            result[other] = unit
            if other in wanted:
                wanted.remove(other)
        changed = dict(target.under(unit)) != dict(view.local.state.under(unit))
        if changed and unit not in wanted:
            wanted.append(unit)
        elif not changed and unit in wanted:
            wanted.remove(unit)
        return result

    def _recover(self) -> None:
        """A pull stopped after it wrote files. Then a file of this machine can be new only
        because one of these files names it."""
        try:
            pending = self._json(self.pending_file)
            known = {*pending["sent"], *pending["coming"]} if pending else set()
        except (SyncError, KeyError, TypeError):
            raise SyncError(
                f"a record of a pull that stopped is damaged. Delete {self.pending_file}, and "
                "then read the plan of the next push with care"
            ) from None
        if pending:
            new = self._sent_files() - known
            self.store.named |= new
            self._save()

    def _save(self) -> None:
        self.store.save()
        self.pending_file.unlink(missing_ok=True)

    def _hold_named(self, writer: Writer, before: set[str], result: Result) -> None:
        """A setting that arrives can name a file that was only on this machine. That is no
        decision of the user to send the file."""
        if self.store.guest:
            return  # nothing leaves a guest machine
        written = {file for file, _ in result.written}
        for file in self._sent_files() - before:
            came = any(covers((file, ()), (f, ())) for f in written)
            if not came and not (file in writer.target.names() and not writer.in_the_way(file)):
                self.store.named.add(file)

    def _join_vault(self) -> bytes | None:
        """The vault after a pull. Two changed vaults merge by name, with both passwords."""
        file = self.folder / VAULT
        here = file.read_bytes() if file.is_file() else None
        before, there = (self.repository.tree(c).get(VAULT) for c in self._commits())
        if here is None or here == before:
            return there
        if there in (before, here, None):
            return here
        if (self.store.folder / secretcli.NEW_VAULT).exists():
            # The password of the other vault is lost, so nobody can join the two.
            self.say("The new vault of this machine replaces the one in the repository.")
            return here
        if not self.interactive:
            raise SyncError("the vault changed on two machines. Pull in a terminal")
        self.say("The vault changed on two machines. First, open the vault of this machine.")
        self.say("If the password of the repository is lost, run: aisync secrets new-vault")
        first, password = vaults.open_with_tries(here, self.ask_hidden)
        self.say("Now open the vault of the repository.")
        second, _ = vaults.open_with_tries(there, self.ask_hidden)
        joined = vaults.merge(first, second, secretcli.choose_entry(self.ask, self.say))
        self.say("The vault has the Master Password of this machine now.")
        return vaults.seal(joined, password)

    # Archive.

    def export(self, *, full: bool = False, with_secrets: bool = False) -> bytes:
        """The portable form as one file. This needs no network and no repository."""
        if self.store.guest:
            raise SyncError(GUEST)
        with self.lock():
            if self.store.guest:  # another run can start guest mode while this one waits
                raise SyncError(GUEST)
            return self._export(full=full, with_secrets=with_secrets)

    def _export(self, *, full: bool, with_secrets: bool) -> bytes:
        levels = {Severity.BLOCK} if self.interactive else {Severity.BLOCK, Severity.WARN}

        def hold(finding: Finding) -> bool:
            return finding.severity in levels

        view = self.view(keep="local", hold=hold)
        views = [view]
        if full:
            other = replace(self, private=True)
            side = replace(view.side, private=True, full=True)
            views.append(other.view(keep="local", hold=hold, side=side, source={}))
        warned = self._hold_back(view)
        for each in views:
            if each.report.scan_error:
                raise SyncError(f"the secret scan is not complete: {each.report.scan_error}")
            self.stopped |= {a: each.local.held[a] for a in each.local.stopped}
            for area, reason in each.local.held.items():
                if reason not in _QUIET and not (full and each is view and reason in _LOCAL):
                    old = any(True for _ in each.remote.state.under(area))
                    text = "in its version from the repository" if old else "not in the archive"
                    self.say(f"  {text}: {label(area)}: {reason}")
        for item in view.report.local_only if full else ():
            if item.key[:1] == ("hooks",) and item.cls is not SyncClass.REINSTALL:
                self.say(f"  not in the archive: {item.place}: {item.cls} hooks have no name")
        if warnings := view.report.of(Severity.WARN):
            self.say(f"{counted(len(warnings), 'warning')}. Details: aisync check")
        self._own_rules(view)
        self._warn(warned)
        archive = Archive(self.machine.os, tool_versions(self.machine.which))
        view.remote.update(view.merged.state)
        archive.portable = view.remote.purge(self._account_areas(view))
        archive.portable[RULES] = self.store.rules_text(self.store.shared)
        self._last_check(self._committed(), archive.portable, view)
        if full:
            found = units(views[1].merged.state.leaves())
            self._plan(
                "Items of an account or of this machine:", State(), views[1].merged.state, found
            )
            if not self.interactive or not self._agrees("Add these items to the archive?"):
                raise Stopped("nothing was written")
            archive.account = views[1].remote.update(views[1].merged.state)
            self._last_check({}, archive.account, views[1])
        texts = [
            c.decode("utf-8", "ignore")
            for t in (archive.portable, archive.account)
            for c in t.values()
        ]
        archive.secrets = sorted(set().union(*(needed(t) for t in texts)))
        password = ""
        if full or with_secrets:
            if not self.interactive:
                raise Stopped("a password needs a terminal")
            self.say("The archive needs a password. Nobody can recover it.")
            password = secretcli.new_password(self.ask_hidden, self.ask, self.say)
        if with_secrets:
            stored = {k: v for each in views for k, v in each.values.secrets.items()}
            found = {n: stored[n] for n in archive.secrets if n in stored}
            archive.vault = vaults.seal(vaults.update({}, found, self.secrets.purposes), password)
        elif archive.secrets:
            self.say(f"The archive holds no values for: {', '.join(archive.secrets)}")
        content = archive.pack()
        return vaults.encrypt(content, password) if full else content

    def restore(
        self, content: bytes, *, yes: bool = False, dry_run: bool = False, only: Sequence[str] = ()
    ) -> Result:
        """Like a pull, but from an archive. Local content stays until the user answers."""
        archive = self.open_archive(content)
        return self.install(archive, yes=yes, dry_run=dry_run, only=only)

    def open_archive(self, content: bytes) -> Archive:
        if is_encrypted(content):
            if self.store.guest:
                raise SyncError(
                    "this archive holds account items, and they cannot go to a guest machine. "
                    "Make another one with: aisync export"
                )
            content = decrypt(content, self.ask_hidden)
        return unpack(content)

    def install(
        self,
        archive: Archive,
        *,
        yes: bool = False,
        dry_run: bool = False,
        only: Sequence[str] = (),
        setup: bool = False,
    ) -> Result:
        """`setup` compares with the last setup, so a second run asks nothing again."""
        self.again = "run the same command again"
        with self.lock():
            if self.store.guest:
                if archive.account or archive.vault:
                    self.say("Guest mode leaves out the account items and the vault.")
                archive = replace(archive, account={}, vault=b"")
            self.vault = archive.vault
            here = tool_versions(self.machine.which)
            for tool, version in archive.tools.items():
                if older(here.get(tool, ""), version):
                    self.say(
                        f"This machine has {tool} {here[tool]}. The archive is from {version}."
                    )
            archive = replace(archive, portable=dict(archive.portable))
            rules = archive.portable.pop(RULES, b"")
            if rules_kind(rules) != "portable":
                raise SyncError("this archive holds a private repository")
            self.store.shared = self.store.join(self.store.shared, b"", rules)
            self._ask_variables(dry_run, joined=True)
            result = Result()
            areas = []
            if archive.account:
                remote = Remote(archive.account, self.machine, self.store, [FULL])
                areas = units(remote.state.leaves())
            for private, tree in ((False, archive.portable), (True, archive.account)):
                if not tree:
                    continue
                engine = replace(self, private=private)
                side = Side.of(private, self.machine, self.store, self._private_tree())
                side.full = private
                side.machine_areas = [*side.machine_areas, *areas]
                if private:
                    self.say("Items of an account or of one machine:")
                view = engine.view(keep="local", side=side, source=tree, setup=setup)
                part, base = engine._apply(view, yes, dry_run, only)
                if not dry_run and not self.store.guest:  # a later push must know these values
                    engine._keep_written(view, part.written)
                if setup and not dry_run:
                    write_private(engine.synced_file, base.dump())
                self.programs |= engine.programs
                result.written += part.written
                result.left |= part.left
                result.absent |= part.absent
            if not dry_run:
                self._confirm_written(result)
                self._save()
                self._report(result)
                self._first_steps()
            return result

    def _leave(self, result, view: View, target: State, base: State, unit: Address, reason) -> None:
        """This unit stays as it is, so the next pull offers it again."""
        target.take(view.local.state, unit)
        base.take(view.base, unit)
        if reason:
            result.left[unit] = reason

    @property
    def _missing_tools(self) -> set[str]:
        missing = {name for name, items in collect(self.machine).items() if items is None}
        return {name for name in missing if self.machine.which(name) is None}

    def _ask_variables(self, dry_run: bool, *, joined: bool = False) -> None:
        if not joined:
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
                    self.store.local.variables.pop(name, None)
                    self.say(f"  {error}")

    def _get_secrets(self, view: View, target: State, wanted: list[Address]) -> None:
        need: dict[str, list[str]] = {}
        for unit in wanted:
            for name in sorted(unknown_values(target, unit, view.values)[0]):
                need.setdefault(name, []).append(label(unit))
        if need and self.interactive:
            # On a new machine, the portable pull runs before the vault has a file here.
            vault = self.vault or self._private_tree().get(VAULT, b"")
            here = secretcli.vault_file(self.store)
            vault = self.vault or (here.read_bytes() if here.is_file() else vault)
            secretcli.fill(self.store, self.secrets, self.ask_hidden, self.say, need, vault)
            view.values.secrets = self.secrets.all() | dict(view.values.secrets)
        elif need:
            secretcli.remember_missing(self.store, self.secrets, need)

    def _unready(self, view: View, target: State, unit: Address) -> str:
        secrets, variables = unknown_values(target, unit, view.values)
        if secrets:
            names = ", ".join(sorted(secrets))
            return f"needs a value for {names}. Run aisync secrets fill, then {self.again}"
        if variables:
            names = ", ".join(sorted(variables))
            return f"needs a folder for {names}. To give it, {self.again} in a terminal"
        return ""

    @staticmethod
    def _no_plugin(target: State, unit: Address) -> str:
        """Without its files, Claude Code reports an error for a plugin at each start."""
        if target.get(unit) is MISSING:
            return ""
        name, names = extensions.switched(unit), extensions.names_in(target)
        if (name and name not in names) or (unit == extensions.MARKET_ADDRESS and not names):
            return "its plugin is not on this machine"
        return ""

    def _no_script(self, view: View, target: State, unit: Address, result: Result) -> str:
        """A setting for a script that the user did not take gives an error in each session."""
        # A permission rule works without the script, and a missing one can remove a limit.
        if unit[1][:1] in ((), ("permissions",)) or target.get(unit) is MISSING:
            return ""
        text = rendered(target, unit, view.values)
        for file, key in result.left:
            tool, _, path = file.partition("/")
            place = locate(self.machine, Item(tool, path, SyncClass.SYNC))
            name = re.escape(path.removeprefix("~/"))
            if not key and not os.path.lexists(place) and re.search(rf"/{name}\b", text):
                return f"needs {file}, which is not on this machine"
        return ""

    def _refused(self, view: View, target: State, unit: Address) -> str:
        """Ask before code reaches this machine. `--yes` does not count here."""
        weaker = takes_guard_away(view.local.state, target, unit)
        weaker = weaker or self._stops_hooks(view.local.state, target, unit)
        if not weaker and not unit_needs_approval(target, unit):
            return ""
        approved = self._json(self.approved_file)
        mark = digest(rendered(target, unit, view.values).encode())
        if not weaker and approved.get(label(unit)) == mark:
            return ""
        if not self.interactive:
            text = "removes a limit" if weaker else "can run code"
            return f"{text}, and needs your approval in a terminal"
        text = (
            "removes a limit or a check"
            if weaker
            else "can run code or change what an agent can do"
        )
        self.say(f"\n{label(unit)} {text}:")
        old = view.local.state if not view.report.scan_error else State()
        # A variable can hold a part of a command, so the question shows the real text.
        before, after = (as_shown(s, unit, view.values) for s in (old, target))
        self._lines(before, after, unit, whole=True)
        if not self._agrees("  Write it on this machine?"):
            return "not approved"
        if target.get(unit) is MISSING and unit[1]:
            return ""
        self._approve(label(unit), mark)
        return ""

    def _stops_hooks(self, old: State, new: State, unit: Address) -> bool:
        """True if the change turns off an installed plugin that has hooks."""
        file, key = unit
        if file != extensions.SETTINGS or key[:1] != ("enabledPlugins",) or len(key) != 2:
            return False
        if extensions.switched(unit) or old.get(unit) is not True or new.get(unit) is True:
            return False
        name, _, market = key[1].rpartition("@")
        folder = extensions.installed_folder(self.machine, key[1])
        if market == "skills-dir":
            folder = extensions.claude_folder(self.machine) / "skills" / name
        return folder is not None and extensions.can_guard(folder)

    def _approve(self, name: str, mark: str) -> None:
        """Only the last version has an approval, so nobody can bring an older one back."""
        approved = self._json(self.approved_file)
        if approved.get(name, "") == mark:
            return
        approved[name] = mark
        approved = {n: m for n, m in approved.items() if m}
        write_private(self.approved_file, json.dumps(approved, indent=1).encode())

    def _mark_current(self, state: State, unit: Address, values: Values) -> None:
        """This version is on this machine now, so it needs no approval again."""
        needed = unit_needs_approval(state, unit)
        mark = digest(rendered(state, unit, values).encode()) if needed else ""
        self._approve(label(unit), mark)

    def _resolve(self, conflict: Conflict, view, result, target, base, wanted) -> None:
        if conflict.folder:
            self._resolve_folder(conflict.address, view, result, target, base, wanted)
            return
        unit, address = unit_of(conflict.address), conflict.address
        if not self.interactive:
            base.take(view.base, address)
            result.left[address] = f"changed on both sides. To decide, {self.again} in a terminal"
            return
        self.say(f"\n{label(address)} has two versions:")
        shown = self._both_names(conflict, view)
        old, new = State(), State()
        old.put(address, shown.local)
        new.put(address, shown.remote)
        self.say("    - this machine    + repository")
        self._show(old, new, address, view.report)
        joined = _both(shown)
        options = ["l  keep this machine", "r  take the repository", "e  edit", "s  decide later"]
        if joined:
            options.insert(2, "b  keep both texts in one file, first the one of this machine")
        for text in options:
            self.say(f"    {text}")
        self.say("    ll or rr  the same answer for all that remain")
        answer = self._same_answer
        if not answer:
            answer = self._menu(("l", "r", "e", "s", "ll", "rr", *(["b"] if joined else [])))
        if answer in ("ll", "rr"):
            answer = self._same_answer = answer[0]
        value = conflict.remote if answer == "r" else None
        if value is MISSING and address[0].split("/")[1] == "~":
            self.say("  The file is outside the folder of the tool, so it stays here.")
            answer = "l"
        if answer == "b":
            value = joined
            if self.repository.connected:
                self.say("  The next push sends the joined text. To keep it here: aisync classify")
        if answer == "e":
            value = self._edit(shown)
        if answer == "s" or (answer == "e" and value is None):
            base.take(view.base, address)
            result.left[address] = "not decided"
        elif answer != "l":
            target.put(address, value)
            if unit not in wanted and not equal(value, conflict.local):
                wanted.append(unit)

    def _both_names(self, conflict: Conflict, view: View) -> Conflict:
        """If a side renamed the file only in case, the user must see its version too."""
        file, local, remote = conflict.address[0], view.local.state, view.remote.state
        if conflict.address[1]:
            return conflict
        if conflict.local is MISSING:
            names = self._renamed_here(view, unit_of(conflict.address))
            if here := next((f for f, name in names.items() if name == file), ""):
                self.say(f"    It has the name {_other_part(here, file)} on this machine.")
                return replace(conflict, local=local.get((here, ())))
        elif conflict.remote is MISSING:
            there = spelled(file, spelling(remote.names()))
            if there in remote.names() - local.names() - view.base.names():
                self.say(f"    It has the name {_other_part(there, file)} in the repository.")
                return replace(conflict, remote=remote.get((there, ())))
        return conflict

    def _menu(self, answers: Sequence[str]) -> str:
        while (answer := self.ask("  > ").strip().lower()) not in answers:
            self.say(f"  Enter one of: {', '.join(answers)}")
        return answer

    def _resolve_folder(self, unit: Address, view, result, target, base, wanted) -> None:
        """This machine and the repository have different folders with the same name."""
        if not self.interactive:
            base.take(view.base, unit)
            result.left[unit] = f"another one has this name. To decide, {self.again} in a terminal"
            return
        self.say(f"\n{label(unit)} is not the same on this machine and in the repository:")
        self.say("    - this machine    + repository")
        if view.report.scan_error:
            self.say(f"    not shown, because of the secret scan: {view.report.scan_error}")
        else:
            self._lines(view.local.state, view.remote.state, unit)
        for text in ("l  keep this machine", "r  take the repository", "s  decide later"):
            self.say(f"    {text}")
        answer = self._same_answer or self._menu(("l", "r", "s"))
        if answer == "s":
            base.take(view.base, unit)
            result.left[unit] = "not decided"
        elif answer == "r":
            target.take(view.remote.state, unit)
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

    def _write(self, view: View, writer: Writer, base: State, wanted, result: Result) -> None:
        files: dict[str, list[Address]] = {}
        old, target = view.local.state, writer.target
        for unit in wanted:
            for file in {f for s in (old, target) for f, _ in s.under(unit)}:
                if equal(old.get((file, unit[1])), target.get((file, unit[1]))):
                    continue
                files.setdefault(file, []).append((file, unit[1]))
        if not files:
            return
        # An empty copy means that there was no record.
        synced = self.synced_file.read_bytes() if self.synced_file.is_file() else b""
        files_before = {self.synced_file.name: synced, "run": self.run.encode()}
        snapshot = Snapshot.begin(self.snapshots, files_before)
        copies = self._json(self.copies_file)
        # A setting can name a script, so files come first. Deletions come last.
        # A new name can be the same file in another case, so that old name goes before it.
        renamed = {writer.renamed(f) for f in files}

        def place(file: str) -> tuple:
            return file not in renamed, target.get((file, ())) is MISSING, is_data(file), file

        order = sorted(files, key=place)
        for file in order:
            addresses = list(view_addresses(view.merged, file, files[file]))
            try:
                plan = writer.plan(file, addresses or files[file])
                execute(plan, snapshot, copies, self.before)
                if file in renamed:
                    _drop_empty(plan.path.parent, len(file.split("/")) - 2)
                elif writer.renamed(file):
                    _name_folders(plan.path, file.split("/")[1:])
                result.written += files[file]
                self._remember(old, target, files[file])
            except WriteError as error:
                for address in files[file]:
                    self._leave(result, view, target, base, address, str(error))
        self._catalog(files, snapshot, copies)
        write_private(self.copies_file, json.dumps(copies, indent=1).encode())
        self._after_write(files)

    def _catalog(self, files: Iterable[str], snapshot: Snapshot, copies: dict[str, str]) -> None:
        """List the self-made plugins of this machine for Claude Code."""
        root = extensions.claude_folder(self.machine)
        if not any(f.startswith(extensions.unit("")[0]) for f in files):
            return
        path, content = extensions.catalog_file(root), extensions.catalog(root)
        if content == (path.read_bytes() if path.is_file() else None):
            return
        name = f"claude/{extensions.FOLDER}/catalog"
        execute(
            Write(name, path, lambda _: content, expected=fingerprint_of(path)),
            snapshot,
            copies,
            self.before,
        )

    def _remember(self, old: State, target: State, addresses: Iterable[Address]) -> None:
        """Note the plugins that aisync adds, so that a removal can delete their downloads."""
        root = extensions.claude_folder(self.machine) / "plugins"
        for address in addresses:
            table, name = (*address[1], "", "")[:2]
            if old.get(address) is not MISSING or target.get(address) is MISSING:
                continue
            plugin, _, market = name.rpartition("@")
            if table == "enabledPlugins" and not (root / "cache" / market / plugin).exists():
                self.before.plugins = sorted({*self.before.plugins, name})
            elif table == "extraKnownMarketplaces" and not (root / "marketplaces" / name).exists():
                self.before.markets = sorted({*self.before.markets, name})
        self.before.save()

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
        """Say what new items need and this machine does not have."""
        servers = {str(k) for k in target.data.get("claude/.claude.json", {}).get("mcpServers", {})}
        claude = collect(self.machine)["claude"] or []
        servers |= {i.key[1] for i in claude if i.key[:1] == ("mcpServers",)}
        servers = {server_id(name) for name in servers}
        for unit in wanted:
            shown = as_shown(target, unit, view.values)
            for file, value in target.under(unit):
                place, live = label((file, unit[1])), shown.get((file, unit[1]))
                for text in arriving(self.machine, self.store, file, unit[1], value, live):
                    self.say(f"    {place}: {text}")
                value = {unit[1][-1]: live} if unit[1] else value
                for text in self._missing(file, value, servers):
                    self.say(f"    {file} needs {text}")

    def _not_allowed(self, view: View, target: State, unit: Address) -> str:
        """The company decides which plugin marketplaces work on this machine."""
        policy = self.machine.managed()
        if not policy or not any(True for _ in target.under(unit)):
            return ""
        table, name = (*unit[1], "", "")[:2]
        if unit[0].startswith(extensions.unit("")[0]):
            market = extensions.MARKET
        elif table in ("enabledPlugins", "pluginConfigs"):
            market = name.rpartition("@")[2]
        elif table == "extraKnownMarketplaces":
            market = name
        else:
            return ""
        entry = target.get(("claude/settings.json", ("extraKnownMarketplaces", market)))
        source = entry.get("source") if isinstance(entry, dict) else None
        if market == extensions.MARKET:
            folder = extensions.claude_folder(self.machine) / extensions.FOLDER
            source = {"source": "directory", "path": folder.as_posix()}
        elif source is None and market in EVERYWHERE:
            known = {"claude-plugins-official": OFFICIAL, "skills-dir": {"source": "skills-dir"}}
            source = known.get(market)
        return policy.market(source or marketplaces(self.machine).get(market))

    def _company(self, view: View, target: State, wanted: Iterable[Address]) -> None:
        """Say which new items the settings of a company override or turn off."""
        policy = self.machine.managed()
        for unit in wanted if policy else ():
            found = set()
            for file, value in target.under(unit):
                with suppress(ValueError):  # a secret without a value cannot clash
                    if not isinstance(value, Blob):
                        value = map_strings(value, view.values.render)
                found.add(policy.effect((file, unit[1]), value))
            for text in sorted(found - {""}):
                self.say(f"    {label(unit)}: {text}")

    def _missing(self, file: str, value: Any, servers: set[str]) -> Iterator[str]:
        tool, _, path = file.partition("/")
        item, piece = Item(tool, path, SyncClass.SYNC), None
        if isinstance(value, Blob) and value.text is not None:
            piece = Piece(item, value.text)
            programs = programs_of(item, [piece], [])
        else:
            programs = programs_of(item, [], list(extensions.commands_in(value)))
        programs = sorted(p for p in programs if self.machine.which(p) is None)
        self.programs |= set(programs)
        if programs:
            yield f"{', '.join(programs)}, which is not installed"
        if piece:
            for name in sorted(front_matter(piece)[1] - servers):
                yield f"the MCP server {name}, which is not on this machine"
        elif not isinstance(value, Blob) and file.startswith("herdr-app/"):
            names = named_fonts(value) - BUNDLED_FONTS
            available = app_fonts(self.machine) if names else None
            for name in sorted(n for n in names if available and n.lower() not in available):
                yield f"the font {name}, which is not installed"

    def _say_absent(self, result: Result) -> None:
        for tool, number in result.absent.items():
            count = counted(number, "item")
            self.say(f"{TOOLS[tool][0]} is not on this machine, so {count} did not arrive.")

    def _report(self, result: Result) -> None:
        self.say(f"{counted(len(result.written), 'change')} written.")
        self._say_absent(result)
        if any(k[:1] == ("enabledPlugins",) for _, k in result.written):
            self.say("Claude Code gets the new plugins at its next start.")
        area = extensions.unit("")[0]
        mods = sorted({f.split("/")[2] for f, _ in result.written if f.startswith(area)})
        if self.private and mods:
            # The two entries in settings.json belong to the portable repository.
            folder = extensions.claude_folder(self.machine) / extensions.FOLDER
            self.say(f"To load the plugins, run: claude plugin marketplace add {folder}")
            for name in mods:
                self.say(f"  claude plugin install {name}@{extensions.MARKET}")
        for address, reason in result.left.items():
            self.say(f"  left as it is: {label(address)}: {reason}")

    # Push.

    def push(self, *, yes: bool = False, dry_run: bool = False) -> Result:
        if self.store.guest:
            raise SyncError(GUEST)
        self._connected()
        with self.lock():
            if not dry_run:
                self._check(writing=True)
            self.repository.fetch()
            if self.repository.head != self.repository.remote_head:
                raise BehindError
            # Without a terminal nobody can agree to a warning, so it stops its item.
            levels = {Severity.BLOCK} if self.interactive else {Severity.BLOCK, Severity.WARN}
            view = self.view(
                keep="remote", hold=lambda f: f.severity in levels and f.check not in ADVICE
            )
            if view.report.scan_error:
                raise SyncError(f"the secret scan is not complete: {view.report.scan_error}")
            if not dry_run:
                self._store_names(view)
            self._own_rules(view)
            warned = self._hold_back(view)
            result = Result(left={a: view.local.held[a] for a in view.local.stopped})
            changed = units(view.merged.outgoing)
            self._plan("Changes in the repository:", view.remote.state, view.merged.state, changed)
            for area, reason in view.local.held.items():
                if self.private and reason == IN_PRIVATE:
                    continue  # the item belongs to the portable repository now
                if any(True for _ in view.remote.state.under(area)) or reason not in _QUIET:
                    self.say(f"  not sent: {label(area)}: {reason}")
            self._warn(warned)
            for conflict in view.merged.conflicts:
                self.say(f"  ! {label(conflict.address)}: changed on both sides. Run: aisync pull")
            warnings = view.report.of(Severity.WARN)
            if self.interactive and warnings:
                self.say(f"{counted(len(warnings), 'warning')}. Details: aisync check")
                for finding in (f for f in warnings if f.check in ("encoding", "private-host")):
                    self.say(f"  {finding.place}: {finding.message}")
            old_copies = [] if self.private else self._old_copies(view, dry_run)
            changed += [a for a in old_copies if a not in changed]
            extras = self._extras()
            if not changed and all(view.remote.tree.get(n) == c for n, c in extras.items()):
                self.say("Nothing to push.")
                if not dry_run:
                    self._keep_values(view, view.remote.tree, view.remote.tree)
                return result
            deleted = [u for u in changed if not any(True for _ in view.merged.state.under(u))]
            if dry_run:
                return result
            if len(deleted) > MOST_DELETIONS:
                self.say(f"This push deletes {len(deleted)} items on all your machines.")
                if not self.interactive or not self._agrees("Is this correct?"):
                    raise Stopped("nothing changed, because the push deletes many items")
            self._confirm("Push this plan?", yes)
            self._check(writing=True)  # the questions can take a long time
            self._publish(view, changed, extras, old_copies)
            result.written = changed
            self.say(f"{counted(len(changed), 'change')} pushed.")
            return result

    def _warn(self, warned: Mapping[Address, str]) -> None:
        for address, text in warned.items():
            self.say(f"  {label(address)}: {text}")
        if warned:
            self.say("  Make sure that the new text is no secret: aisync diff")

    def _hold_back(self, view: View) -> dict[Address, str]:
        """Take changes out of a push that can do harm. Without a terminal, nobody can agree to
        a warning, so it stops its item too. Returns the warnings for the plan."""

        def hold(unit: Address, reason: str) -> None:
            view.local.held[unit] = reason
            view.local.stopped.add(unit)
            view.merged.state.take(view.remote.state, unit)
            view.merged.outgoing = [a for a in view.merged.outgoing if not covers(unit, a)]

        # A file that this push adds must not have the name of a file that stays.
        folds = self.machine.os in ("macos", "windows")
        both = view.remote.state.names() & view.merged.state.names()
        stays = spelling(both)
        for unit in units(view.merged.outgoing):
            for file, _ in view.merged.state.under(unit) if folds and not unit[1] else ():
                name = file if file in both else spelled(file, stays)
                if name != file:
                    text = f"the repository has this name in upper or lower case: {name}"
                    hold(unit, text)
                    break
        for address in list(view.merged.outgoing):
            name = folded(address[0])
            crowded = any(covers((place, ()), (name, ())) for place in view.remote.crowded)
            sides = (s.get((address[0], ())) for s in (view.remote.state, view.merged.state))
            if crowded and MISSING in sides:
                # Without this file, the other name takes its place on this machine.
                hold(unit_of(address), "the repository has two names that differ only in case")
        warned = self._plain_texts(view)
        if not self.interactive:
            for address, text in warned.items():
                hold(unit_of(address), f"{text}. To send it, push in a terminal")
            warned = {}
        for unit, reason in self._waiting_names(view).items():
            hold(unit, reason)
        return warned

    def _waiting_names(self, view: View) -> dict[Address, str]:
        """A new name in another case can wait here. Until it arrives, the old one stays. If it
        is the name of a folder, the complete folder waits, or it gets two names."""
        stored, here = (_places_in(s.names()) for s in (view.remote.state, view.local.state))
        outgoing = view.merged.outgoing
        result: dict[Address, str] = {}
        for place, file in _waiting_files(view):
            old, new = _other_case(file, place)
            if old in here or new in stored:  # Linux can have both names
                if self._on_disk(place, file):
                    result[unit_of((file, ()))] = "its new name waits"
                continue
            for address in outgoing:
                if covers((old, ()), address):
                    result[unit_of(address)] = "its new name waits"
                elif covers((new, ()), address):
                    result[unit_of(address)] = "another file of its folder waits"
        return result

    def _on_disk(self, place: str, file: str) -> bool:
        """True if the place has this file, with any case in the names below the place."""
        tool, _, path = place.partition("/")
        found = [locate(self.machine, Item(tool, path, SyncClass.SYNC))]
        for part in folded(file).split("/")[place.count("/") + 1 :]:
            inside = (child for folder in found if folder.is_dir() for child in folder.iterdir())
            found = [child for child in inside if folded(child.name) == part]
        return any(still_there(path, self.machine.home) for path in found)

    def held_secrets(self) -> list[Finding]:
        """For `aisync check`: the places that a push warns about."""
        if self.store.guest or not self.repository.connected:
            return []
        if not _names_in(self.newest()):
            return []
        # `check` already did the search of gitleaks, and it takes the most time.
        warned = self._plain_texts(replace(self, scan=lambda _: []).view(keep="remote"))
        return [
            Finding(HELD, Severity.WARN, _item_of(address), f"{text}. To see it: aisync diff", "")
            for address, text in warned.items()
        ]

    @staticmethod
    def _plain_texts(view: View) -> dict[Address, str]:
        """Places that held a secret in the repository and get plain text with this push."""
        warned = {}
        gone = [a for a in view.merged.outgoing if view.merged.state.get(a) is MISSING]
        gone = [b.text or "" for a in gone if isinstance(b := view.remote.state.get(a), Blob)]
        gone = [text for text in gone if needed(text)]
        for address in view.merged.outgoing:
            old, new = (s.get(address) for s in (view.remote.state, view.merged.state))
            olds = [old]
            if old is MISSING and isinstance(new, Blob):  # perhaps a file with a new name
                olds = [Blob(text.encode()) for text in earlier_texts(new.text or "", gone)]
            if names := {name for old in olds for name in _plain_now(old, new, address[1])}:
                text = f"held the secret {', '.join(sorted(names))}, and gets plain text now"
                warned[address] = text
        return warned

    def _account_areas(self, view: View) -> list[Address]:
        """Items that belong to an account now. An earlier push can have sent them."""
        held = (a for a, reason in view.local.held.items() if reason == ACCOUNT)
        areas = [place for a in held for place in self._with_switch(a)]
        return [*areas, *((c.item, c.key) for c in self.store.opted.choices)]

    def _old_copies(self, view: View, dry_run: bool) -> list[Address]:
        """Offer to delete the copy of an item that belongs to an account now."""
        found = []
        for area in self._account_areas(view):
            decision = Decision(area[0], area[1], "old-copy", "")
            if not any(True for _ in view.remote.state.under(area)):
                continue
            self.say(f"  the repository still has a copy from before: {label(area)}")
            if dry_run or not self.interactive or self.store.accepts(decision):
                continue
            self.say("    Your other machines delete the item too. The git history keeps it.")
            if self._agrees("    Delete the copy in the repository?"):
                found += self._with_switch(area)
                for place in self._with_switch(area):
                    view.merged.state.take(State(), place)
            else:
                self.store.accept(decision, shared=False)
                self.store.save()
        return found

    @staticmethod
    def _with_switch(area: Address) -> list[Address]:
        """The entry in settings.json holds the name of the plugin too."""
        parts = area[0].split("/")
        plugin = len(parts) == 3 and parts[1] == extensions.AREA
        return [area, extensions.switch(parts[2])] if plugin else [area]

    def _committed(self) -> Tree:
        return (
            self.repository.tree(self.repository.remote_head) if self.repository.connected else {}
        )

    def _extras(self) -> Tree:
        """Files of aisync itself in the repository."""
        extras = {RULES: self._rules_text()}
        if self.private:
            tools = tool_versions(self.machine.which)
            profile = Profile(
                self.store.machine_id,
                self.machine.os,
                tuple(self.store.local.roles),
                tools,
                tuple(p for p in COMMON if self.machine.which(p) is None),
            )
            extras[f"machines/{profile.id}.toml"] = profile.text()
            if (self.folder / VAULT).is_file():
                extras[VAULT] = (self.folder / VAULT).read_bytes()
        return extras

    def _publish(
        self, view: View, changed: list[Address], extras: Tree, purged: Sequence[Address] = ()
    ) -> None:
        old_tree = dict(view.remote.tree)
        view.remote.update(view.merged.state)
        tree = view.remote.purge(purged)
        # A deleted binding can change a key map, so the rules come after the update.
        tree |= extras | {RULES: self._rules_text()}
        self._last_check(old_tree, tree, view)
        # Also after a push that stops, only the store tells that such a value is a secret.
        self._keep_values(view, tree, old_tree)
        self.store.save()
        try:
            self.repository.publish(tree, f"Update {counted(len(changed), 'item')}")
        finally:
            # The clone can go back to the last fetch, but the rules of the user stay.
            write_private(self.folder / RULES, tree[RULES])
            if VAULT in extras:
                write_private(self.folder / VAULT, extras[VAULT])
        self.secrets.sent(_names_in(tree))
        if VAULT in extras:
            (self.store.folder / secretcli.NEW_VAULT).unlink(missing_ok=True)
        base = view.merged.state
        for address in (*view.merged.incoming, *(c.address for c in view.merged.conflicts)):
            base.take(view.base, address)
        for area in view.local.held:
            base.take(view.base, area)
        for area in purged:
            base.take(State(), area)  # the item of this machine stays, also if it syncs again
        self._note_moved(view, base, [*purged, *view.side.orphans(view.base)], pushed=True)
        write_private(self.synced_file, base.dump())
        for unit in changed:
            self._mark_current(view.local.state, unit, view.values)

    def _keep_values(self, view: View, tree: Tree, old_tree: Tree) -> None:
        """Store the values that the repositories need. Another machine can take the name of a
        secret that did not leave this one. An earlier value stays, because it has no other
        place."""
        other = replace(self, private=not self.private).newest()
        earlier = {new: old for old, new in view.report.earlier.items()}
        names, before = _names_in(tree, other) | earlier.keys(), _names_in(old_tree, other)
        places: dict[str, list[Address]] | None = None
        if waiting := self.secrets.unsent.keys():
            places = _places(view.merged.state)
            self.secrets.note_places(self.kind, {name: places.get(name, []) for name in waiting})
        for secret in view.report.secrets:
            name, stored = secret.name, self.secrets.get(secret.name)
            if stored != secret.value and (stored is not None or name in names):
                if stored is None and name not in before:
                    places = _places(view.merged.state) if places is None else places
                    here = [(secret.item.file, secret.key), *places.get(name, ())]
                    self.secrets.wait(name, self.kind, here, earlier.get(name, ""))
                self._store(secret)

    def _keep_written(self, view: View, written: Iterable[Address]) -> None:
        """An item that arrived can hold a value that only another item here had. A later push
        must know this value, also if the user changes the other item first. A new name of this
        machine waits for the push, because another machine can take it before."""
        texts = [text for unit in written for text in texts_of(view.merged.state, unit)]
        arrived = {name for text in texts for name in needed(text)}
        # An item that both sides already had is not in `written`.
        here, there = view.local.state, view.remote.state
        both = (a for a in here.leaves() if equal(here.get(a), there.get(a)))
        texts += (text for address in both for text in _texts_at(here, address))
        names = {name for text in texts for name in needed(text)}
        names = (names & _names_in(view.remote.tree)) - set(view.report.earlier.values())
        stored, places = self.secrets.all(), _places(view.merged.state)
        for secret in view.report.secrets:
            if secret.name in names and secret.name not in stored:
                self._keep(view, secret, names, places)
        # A text that arrived has the value that is here now, and the store can have an older one.
        found = (s for s in view.report.secrets if s.name in names & arrived & stored.keys())
        self._keep_apart(view, [s for s in found if s.value not in stored.values()], places)

    def _keep_replaced(self, view: View, wanted: Iterable[Address]) -> None:
        """A text can still have a value that the plan takes away from its place, also in the other
        repository, or in an item that syncs later. Then only the store can tell that this value
        is a secret."""
        wanted, places = list(wanted), _places(view.merged.state)
        earlier = set(view.report.earlier.values())

        def replaced(secret: Secret) -> bool:
            address = (secret.item.file, secret.key)
            stays = address in places.get(secret.name, ())
            return not stays and any(covers(unit, address) for unit in wanted)

        if not self.store.guest:  # nothing leaves a guest machine
            found = (s for s in view.report.secrets if s.name not in earlier)
            self._keep_apart(view, [s for s in found if replaced(s)], places)

    def _keep_apart(
        self, view: View, secrets: Iterable[Secret], places: Mapping[str, list[Address]]
    ) -> None:
        """Other machines can know an older value for the name of a secret. So a pull never writes
        over a stored value. The new one gets a free name."""
        stored, earlier = self.secrets.all(), view.report.earlier.values()
        secrets = [s for s in secrets if stored.get(s.name) != s.value]
        if not secrets:
            return
        trees = (replace(self, private=private).newest() for private in (False, True))
        taken = _names_in(view.remote.tree, *trees)
        used: dict[str, str | None] = dict.fromkeys(taken)
        used |= {s.name: s.value for s in view.report.secrets if s.name not in earlier} | stored
        for secret in secrets:
            name = secret.name
            if name in taken or name in stored:
                others = (f"{name}_{number}" for number in itertools.count(2))
                name = next(n for n in others if used.get(n, secret.value) == secret.value)
            used[name] = secret.value
            if stored.get(name) != secret.value:
                # No place has the free name before a push. If another machine uses it, the
                # value there is a different one.
                known = places if name == secret.name else {}
                self._keep(view, replace(secret, name=name), taken, known)

    def _keep(
        self, view: View, secret: Secret, sent: Collection[str], places: Mapping[str, list[Address]]
    ) -> None:
        """Store a value that did not leave this machine. The names of an archive can belong to
        other secrets in the repository."""
        if view.archive or secret.name not in sent:
            self.secrets.wait(secret.name, self.kind, places.get(secret.name, ()))
        self._store(secret)

    def _store(self, secret: Secret) -> None:
        if not self.secrets.put(secret.name, secret.value, secret.purpose):
            self.say(f"No keychain is available. {secret.name} is in a private file here.")

    def _note_moved(
        self, view: View, base: State, gone: Iterable[Address], *, pushed: bool
    ) -> None:
        """Keep the text of the items that leave this repository, until the other one has it.
        The user can also move a part of a text, so each line with a secret counts. This is also
        true for a line that waits here for a push, if the repository does not have it now."""
        theirs = replace(self, private=not self.private)
        moved, there = self._moved(), theirs.last_synced()
        for area in gone:
            moved.take(view.base, area)
        for unit in units([*base.leaves(), *there.leaves()]):
            moved.take(State(), unit)
        # Later, an item that waits can still bring a line of the other repository to this one.
        # The user can change the class of such an item. Other items stay here for good.
        own = {a for a, reason in view.local.held.items() if reason == ACCOUNT}
        own = {area for area in own if default_class(area) is not SyncClass.ACCOUNT}
        items = view.local.stopped | _undecided(view) | own
        waits = items or view.merged.conflicts
        for name in () if waits or not pushed else (f"lines/{theirs.kind}", f"waits/{self.kind}"):
            moved.take(State(), (name, ()))
            moved.take(State(), (f"{name}.json", ()))
        here = None
        if all(key for _, key in items):  # nobody sees the text of a file that waits
            # After a pull, this machine has the merged state.
            here = (view.local.state if pushed else view.merged.state).clone()
            for area in view.local.held:
                here.take(State(), area)
        _note_lines(moved, f"waits/{self.kind}", view.base, (base, there), here)
        if theirs.repository.connected:
            _note_lines(moved, f"lines/{self.kind}", view.base, (base, there))
        if any(True for _ in moved.leaves()):
            write_private(self.moved_file, moved.dump())
        else:
            self.moved_file.unlink(missing_ok=True)

    def _last_check(self, old: Tree, new: Tree, view: View) -> None:
        """No stored secret and no marker is in a name or a file that leaves the machine.

        The analysis reads the items. This reads the final files, which also hold the rules.
        """
        stored = view.values.secrets.items()
        # A plain word, for example `postgres`, is also the name of other things.
        secrets = {n: v.encode() for n, v in stored if len(v) >= SHORTEST_ANYWHERE}
        secrets = {n: v for n, v in secrets.items() if not (len(v) < 16 and v.isalpha())}
        accepted = self._accepted_terms(view.report)
        # The user agreed to these names. Two files list names of other files.
        in_names = {t for terms in accepted.values() for t in terms}
        lists = (RULES, "files.json", extensions.SETTINGS)
        for name, content in new.items():
            if old.get(name) == content:
                continue
            if hit := [n for n, s in secrets.items() if s in content or s in name.encode()]:
                raise SyncError(
                    f"{name} would hold the secret {hit[0]}, so nothing left this machine. If it "
                    f"is no secret, run: aisync secrets forget {hit[0]}"
                )
            if self.private or view.side.private:
                continue
            before = self._terms(view.report, old.get(name, b""), name if name in old else "")
            allowed = {t for file, terms in accepted.items() if file in name for t in terms}
            if name.endswith(lists):
                allowed = in_names
            found = self._terms(view.report, content, name) - before - allowed
            if found:
                kind = view.report.kinds[min(found)]
                raise SyncError(
                    f"{name} would hold a marker ({kind}), so nothing left this machine"
                )

    @staticmethod
    def _terms(report: Report, content: bytes, *names: str) -> set[str]:
        """The markers in a file and in its names."""
        if report.pattern is None:
            return set()
        text = "\n".join([readable(content)[0] or "", *names, *map(_words, names)])
        return {t.lower() for t in report.pattern.findall(text)}

    def _accepted_terms(self, report: Report) -> dict[str, set[str]]:
        result: dict[str, set[str]] = {"": set()}
        for finding in report.accepted:
            if finding.check == "marker":
                terms = self._terms(report, b"", finding.evidence.partition("\n")[0])
                result.setdefault(finding.item.file, set()).update(terms)
        return result

    def _own_rules(self, view: View) -> None:
        """A rule that names an account stays on this machine, also if its item is gone."""
        if self.private:
            return
        report, shared, local = view.report, self.store.shared, self.store.local
        known = set().union(*self._accepted_terms(report).values())
        known |= self._terms(report, self._committed().get(RULES, b""))

        def bad(*texts: str) -> bool:
            return bool(self._terms(report, b"", *texts) - known)

        for name in ("accepted", "choices"):
            rows = getattr(shared, name)
            own = [r for r in rows if bad(r.item, *r.key)]
            setattr(shared, name, [r for r in rows if r not in own])
            getattr(local, name).extend(own)
        for name, value in shared.variables.items():
            if bad(value):
                shared.variables[name] = ""
                local.variables.setdefault(name, value)

    # Undo.

    def undo(self) -> list[str]:
        """One command can write two snapshots, one for each repository."""
        with self.lock():
            found = [Snapshot.load(f) for f in reversed(list_snapshots(self.snapshots))]
            if not found:
                raise SyncError("there is no snapshot")
            run = found[0].file("run")
            found = [s for s in found if s is found[0] or (run and s.file("run") == run)]
            self.say("This brings back the files from before the last write:")
            for entry in (e for s in found for e in s.entries):
                self.say(f"  {entry['path']}")
            if not self.interactive:
                raise Stopped("nothing changed. An undo needs a terminal")
            self._confirm("Bring them back?", False)
            kept = [path for snapshot in found for path in self._undo_one(snapshot)]
            if kept:
                self.say("Not changed: " + ", ".join(kept))
            else:
                self.say("Done. The next pull offers the same changes again.")
            return kept

    def _undo_one(self, snapshot: Snapshot) -> list[str]:
        kept = []
        for entry in reversed(list(snapshot.entries)):
            self.before.look(Path(entry["path"]))
            if self._restore(snapshot, entry):
                self.before.undone(Path(entry["path"]), snapshot.ours(entry))
                snapshot.drop(entry)
            else:
                kept.append(entry["path"])
        if not kept:
            for name in SYNCED.values():
                synced = snapshot.file(name)
                if synced:
                    write_private(self.store.folder / name, synced)
                elif synced == b"":
                    (self.store.folder / name).unlink(missing_ok=True)
            snapshot.remove()
        return kept

    def _restore(self, snapshot: Snapshot, entry: dict) -> bool:
        path = Path(entry["path"])
        if entry["after"] is None and fingerprint_of(path) == entry.get("before", ""):
            return True  # the run ended before the write
        if entry["names"] and path.is_file():
            return self._restore_keys(snapshot, entry, path)
        now, stopped = fingerprint_of(path), entry["after"] is None
        if (stopped or now != entry["after"]) and not self._agrees(
            f"  {path} changed since. Replace it?"
        ):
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


_LOCAL = {ACCOUNT, "stays local on this machine", IN_PRIVATE}
_QUIET = {
    ACCOUNT,
    IN_PRIVATE,
    NO_FOLDER,
    "stays local on this machine",
    "never syncs from this machine",
    "is installed by its own program",
}


def _selection(state: State, found: list[Address], only: Sequence[str]) -> set[Address]:
    """The items that the user asked for, by name or by group. A setting or an instruction
    file that names a file brings that file with it."""
    groups, names = set(only) & set(GROUPS), [n for n in only if n not in GROUPS]
    if not only:
        return set(found)
    result = {u for u in found if group_of(u) in groups or (names and _selected(u, names))}
    # The old and the new name of an item in another case belong together.
    folds = {folded(file) for file, key in result if not key}
    result |= {u for u in found if not u[1] and folded(u[0]) in folds}
    text = "\n".join(
        _text(value)
        for unit in result
        for file, value in state.under(unit)
        if file in SHARED_FILES or group_of(unit) == "instructions"
    )
    for unit in found:
        path = unit[0].partition("/")[2].removeprefix("~/")
        own = group_of(unit) in ("skills", "plugins") or unit[1]
        if not own and path in text:
            result.add(unit)
    return result


def _both(conflict: Conflict) -> Blob | None:
    """Two instruction files that have no version in common, one after the other."""
    here, there = conflict.local, conflict.remote
    if conflict.base is not MISSING or not conflict.address[0].endswith(".md"):
        return None
    if not all(isinstance(b, Blob) and b.text is not None and not b.link for b in (here, there)):
        return None
    return Blob(f"{here.text.rstrip()}\n\n{there.text}".encode(), here.executable)


def _selected(unit: Address, only: Sequence[str]) -> bool:
    name = label(unit)
    starts = (part + end for part in only for end in ("/", " > "))
    return not only or name in only or name.startswith(tuple(starts))


def view_addresses(merged: Merged, file: str, wanted: Iterable[Address]) -> Iterator[Address]:
    """The exact keys that changed, so that the write leaves all others alone."""
    changed = (*merged.incoming, *(c.address for c in merged.conflicts))
    for address in changed:
        if address[0] == file and any(covers(w, address) for w in wanted):
            yield address


def _follow_names(base: State, local: State, remote: State) -> None:
    """Two machines can give an item new names that differ only in case. Then the last synced
    state gets the name in the repository, so the item is no new item for this machine."""
    here, there = spelling(local.names()), spelling(remote.names())
    for file in sorted(base.names() - local.names() - remote.names()):
        name = spelled(file, there)
        # On Linux, two names in another case can also be two items.
        if file not in (name, spelled(file, here)) and base.get((name, ())) is MISSING:
            base.put((name, ()), base.get((file, ())))
            base.put((file, ()), MISSING)


def _other_part(first: str, second: str) -> str:
    """The first folder or file name that is different."""
    parts = zip(first.split("/"), second.split("/"), strict=False)
    return next((a for a, b in parts if a != b), first)


def _twins(target: State, wanted: list[Address], skip: set[str], here: set[str]) -> list[Address]:
    """Units with a file that is the same as another file on macOS and Windows. A file that is
    `here` keeps its name."""
    names: dict[str, str] = {}
    for file in sorted(target.names() - skip, key=lambda f: (f not in here, f)):
        names.setdefault(folded(file), file)

    def is_twin(file: str) -> bool:
        return file not in skip and names.get(folded(file), file) != file

    return [u for u in wanted if any(is_twin(file) for file, _ in target.under(u))]


def _waiting_files(view: View) -> Iterator[tuple[str, str]]:
    """Each place that waits here, with a file that this push deletes and that is the same place
    in another case."""
    twins: dict[str, list[str]] = {}
    for name in view.remote.state.names():
        twins.setdefault(folded(name), []).append(name)
    gone = {a[0] for a in view.merged.outgoing if view.merged.state.get(a) is MISSING}
    waits = [file for file, key in view.local.stopped | _undecided(view) if not key]
    for place, file in itertools.product(waits, gone):
        old, new = _other_case(file, place)
        both = any(covers((new, ()), (twin, ())) for twin in twins.get(folded(file), ()))
        # With both files in the repository, they are two items.
        if old and not both and covers((folded(place), ()), (folded(file), ())):
            yield place, file


def _places_in(files: Iterable[str]) -> set[str]:
    """The names of the files, and of the folders that hold them."""
    return {place for file in files for place in _steps(file)}


def _other_case(old: str, new: str) -> tuple[str, str]:
    """The first folder or file with another name in the two paths, if only its case differs."""
    for old_place, new_place in zip(_steps(old), _steps(new), strict=False):
        if old_place != new_place:
            same = folded(old_place) == folded(new_place)
            return (old_place, new_place) if same else ("", "")
    return "", ""


def _steps(path: str) -> Iterator[str]:
    """`a/b/c` gives `a`, `a/b`, and `a/b/c`."""
    return itertools.accumulate(path.split("/"), lambda place, part: f"{place}/{part}")


def _texts_at(state: State, address: Address) -> list[str]:
    """The texts at the address of a leaf."""
    value = state.get(address)
    return [value.text or ""] if isinstance(value, Blob) else [t for _, t in strings(value)]


def _places(state: State) -> dict[str, list[Address]]:
    """Each name of a secret, with the places that have it."""
    places: dict[str, list[Address]] = {}
    for address in state.leaves():
        for name in {n for text in _texts_at(state, address) for n in needed(text)}:
            places.setdefault(name, []).append(address)
    return places


def _undecided(view: View) -> set[Address]:
    return {area for area, reason in view.local.held.items() if reason == NO_CLASS}


def _moved_lines(view: View) -> set[str]:
    """The names of secrets in the lines that another machine changed, and that this machine moved
    to another file."""
    changed = {line.strip() for line in renamed_lines(view.base, view.remote.state)}
    moved, stay = set(), set()
    for file, blob in view.local.state.files.items() if changed else ():
        old = view.base.files.get(file, Blob())
        here, before = ({x.strip() for x in (b.text or "").split("\n")} for b in (blob, old))
        moved |= changed & here - before
        stay |= changed & here & before
    return {name for line in moved - stay for name in needed(line)}


def _names_in(*trees: Tree) -> set[str]:
    """Names of the secrets in the files of a repository, also for other machines."""
    return {n for t in trees for c in t.values() for n in needed(c.decode("utf-8", "ignore"))}


def _note_lines(
    moved: State, name: str, old: State, new: Iterable[State], here: State | None = None
) -> None:
    """Add the lines with a secret that no repository of this machine has now. With the state of
    this machine, only the lines count whose secret waits here for a push."""

    def lines(state: State) -> Iterator[str]:
        texts = (blob.text or "" for blob in state.files.values())
        return (line for text in texts for line in text.split("\n") if needed(line))

    def settings(state: State) -> Iterator[str]:
        texts = (text for data in state.data.values() for _, text in strings(data))
        return (text for text in texts if needed(text))

    def both_names(text: str) -> set[str]:
        return {name for n in needed(text) for name in (n, first_name(n))}

    sides = [{text for state in new for text in side(state)} for side in (lines, settings)]
    texts = [*lines(here), *settings(here)] if here else []
    texts = [text for text in texts if text not in sides[0] | sides[1]]
    # The line here can already have the name of an earlier value, such as `KEY_2`.
    waits = {name for text in texts for name in both_names(text)}

    def lost(texts: Iterable[str], kept: set[str]) -> list[str]:
        gone = (text for text in texts if text not in kept)
        return [text for text in gone if here is None or waits & both_names(text)]

    noted = moved.files.get(name, Blob()).text or ""
    if more := lost(lines(old), sides[0]):
        text = "\n".join(list(dict.fromkeys([*noted.split("\n"), *more]))[-MOST_LINES:])
        moved.files[name] = Blob(text.strip("\n").encode())
    if more := lost(settings(old), sides[1]):
        known = [text for _, text in strings(moved.data.get(f"{name}.json", {}))]
        texts = list(dict.fromkeys([*known, *more]))[-MOST_LINES:]
        moved.data[f"{name}.json"] = {str(n): text for n, text in enumerate(texts)}


def _plain_now(old: Any, new: Any, key: tuple[str, ...]) -> set[str]:
    """Names of the secrets that a place held, if it gets plain text."""
    if isinstance(old, Blob) and isinstance(new, Blob):
        return plain_now(old.text or "", new.text or "")
    if any(side is MISSING or isinstance(side, Blob) for side in (old, new)):
        return set()
    # The entries of a list have no fixed place, so they count together.
    sides: list[dict[tuple[str, ...], set[str]]] = [{}, {}]
    for side, value in zip(sides, (old, new), strict=True):
        for place, text in (*strings(value, key), *numbers(value, key)):
            number = next((n for n, part in enumerate(place) if part.isdigit()), len(place))
            side.setdefault(place[:number], set()).add(text)
    result = set()
    for place, texts in sides[0].items():
        now = {
            text
            for other, found in sides[1].items()
            if place[: len(other)] == other or other[: len(place)] == place
            for text in found
        }
        if now - texts:
            result |= replaced_names(" ".join(texts), " ".join(now))
    return result


def _item_of(address: Address) -> Item:
    tool, _, path = address[0].partition("/")
    return Item(tool, path, SyncClass.SYNC, key=address[1])


def _files(state: State, unit: Address) -> list[str]:
    return [file for file, _ in state.under(unit)]


def _words(name: str) -> str:
    return re.sub(r"[_\W]+", " ", name)


def _drop_empty(folder: Path, most: int) -> None:
    """The folder of an old name must go, or the new name gets its form."""
    for parent in (folder, *folder.parents)[:most]:
        try:
            parent.rmdir()
        except OSError:
            return


def _name_folders(path: Path, parts: list[str]) -> None:
    """A folder with other files keeps its old name, so it gets the new form here."""
    for parent, name in zip(path.parents, reversed(parts[:-1]), strict=False):
        with suppress(OSError):
            names = os.listdir(parent.parent)
            old = [n for n in names if folded(n) == folded(name)]
            if name not in names and len(old) == 1:
                (parent.parent / old[0]).rename(parent.parent / name)


def clean(text: str) -> str:
    return "\n".join(_printable(line) for line in text.split("\n"))


def _text(value: Any, *, whole: bool = False) -> str:
    if value is MISSING:
        return ""
    if isinstance(value, Blob):
        if value.link:
            return f"link to {value.link}"
        if value.text is None and whole:
            # A shell also runs a script with a NUL byte or another encoding.
            return value.content.decode("utf-8", "replace")
        return "(binary file)" if value.text is None else value.text
    return json.dumps(value, indent=2, ensure_ascii=False, default=str) + "\n"


def _printable(line: str) -> str:
    """Content of a repository must not control the terminal."""
    return "".join(c if c.isprintable() or c == "\t" else "\N{REPLACEMENT CHARACTER}" for c in line)


def _lock(stream) -> None:
    if sys.platform == "win32":
        import msvcrt

        stream.seek(0)
        msvcrt.locking(stream.fileno(), msvcrt.LK_NBLCK, 1)
    else:
        import fcntl

        fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
