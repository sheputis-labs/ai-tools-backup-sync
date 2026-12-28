"""Read the live configuration into the portable form, and write changes back."""

import hashlib
import json
import os
import shutil
import stat
import tempfile
import unicodedata
from collections.abc import Callable, Iterable, Mapping
from contextlib import suppress
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any

from . import extensions
from .analysis import Report
from .before import Before
from .content import files_of, value_of
from .documents import DocumentError, load, parse, strings
from .findings import Severity
from .herdr import UNCHANGED, app_key_changes
from .inventory import collect, locate
from .machine import Machine
from .model import Item, SyncClass
from .policy import folded, refusal
from .portable import RoundTripError, same
from .private import restrict
from .secrets import (
    Lines,
    MissingSecrets,
    Placeholders,
    capture_item,
    capture_piece,
    needed,
)
from .shipped import Shipped, apply_difference
from .sides import IN_PRIVATE, Side
from .snapshots import Snapshot, fingerprint_of
from .state import (
    MISSING,
    SHARED_FILES,
    Address,
    Blob,
    State,
    covers,
    decode,
    equal,
    is_data,
    kind_of,
    lookup,
)
from .store import LOCAL_CLASSES, Store
from .variables import MissingVariables, Variables, map_strings

OTHER_MACHINES = "is not for this machine"
ALWAYS_HOLD = {"syntax", "round-trip", "secret"}
ACCOUNT = "belongs to an account or a client, so it stays on this machine"
NO_CLASS = "has no class yet. Run: aisync resolve"
_NOTES = {
    SyncClass.ASK: NO_CLASS,
    SyncClass.ACCOUNT: ACCOUNT,
    SyncClass.MACHINE: "stays local on this machine",
    SyncClass.REINSTALL: "is installed by its own program",
    SyncClass.NEVER: "never syncs from this machine",
}


IN_THE_WAY = "another file is at this place. Move it away, then pull again"


class WriteError(RuntimeError):
    """One file cannot be written. The other files continue."""


@dataclass
class Local:
    state: State = field(default_factory=State)
    held: dict[Address, str] = field(default_factory=dict)  # areas that sync leaves alone
    missing: set[str] = field(default_factory=set)  # tools without a folder
    seen: dict[Path, str] = field(default_factory=dict)  # hash of each file at the read
    own_hooks: dict[str, list] = field(default_factory=dict)  # live hooks that do not sync
    default: set[str] = field(default_factory=set)  # files that the tool itself supplies
    broken: set[str] = field(default_factory=set)  # tools with a file that does not parse
    stopped: set[Address] = field(default_factory=set)  # held by a problem, not by a class

    def reason(self, address: Address) -> str | None:
        for area, text in self.held.items():
            if covers(area, address) or covers(address, area):
                return text
        return None


@dataclass
class Values:
    """What turns the portable form into the live form."""

    variables: Variables
    secrets: Mapping[str, str] = field(repr=False, default_factory=dict)

    @classmethod
    def of(cls, machine: Machine, store: Store, secrets: Mapping[str, str]) -> "Values":
        extra = {k: v for k, v in store.variables().items() if v}
        return cls(Variables.of(machine, extra), secrets)

    def render(self, text: str) -> str:
        return Placeholders(self.secrets).render(text, self.variables)


def digest(content: bytes) -> str:
    return hashlib.sha256(content).hexdigest()


def capture(
    machine: Machine,
    store: Store,
    report: Report,
    values: Values,
    *,
    hold: Callable[[Any], bool],
    known_flags: State,
    side: Side,
) -> Local:
    """`hold` selects the findings that stop an item. `known_flags` gives the executable flag
    on Windows, where files do not have one."""
    local = Local()
    stopped = {f.item.place: f.message for f in report.findings if hold(f)}
    if any(hold(f) for f in report.findings if f.check == "keys" and f.item.tool == "herdr"):
        local.held["herdr/config.toml", ("keys",)] = "has a key binding problem"
        local.stopped.add(("herdr/config.toml", ("keys",)))
    reader = _Reader(machine, report, values, local, known_flags)
    for tool, group in collect(machine).items():
        if group is None:
            local.missing.add(tool)
            continue
        for item in store.apply(group):
            _one(reader, local, item, store, stopped, side)
    local.held |= side.held()
    for rules in (store.shared, store.local):
        for choice in rules.choices:
            if side.private and choice.cls is not SyncClass.ACCOUNT:
                continue
            if choice.cls in LOCAL_CLASSES and choice.key[:1] != ("hooks",):
                local.held.setdefault((choice.item, choice.key), _NOTES[choice.cls])
            elif not _for_us(choice, machine, store):
                local.held[choice.item, choice.key] = OTHER_MACHINES
    for event, groups in reader.hooks.items():
        address = ("claude/settings.json", ("hooks", event))
        if address not in local.held:
            local.state.put(address, [g for _, g in sorted(groups.items())])
    return local


def keep_names(
    state: State, base: State, known: Mapping[str, str], other: State, remote: State
) -> None:
    """A place that did not change keeps its secrets from the last sync. An item can come from
    the `other` repository, so the last sync of that one counts too."""
    lines = Lines(known)
    # A line that moved here gets the names that it has in the repository now.
    newer = lines.newer(base, remote)
    lines.add("\n".join(newer.values()))
    texts: dict[str, str] = {}
    for side in (base, other):  # the lines of both count, also for a file that both have
        for file, blob in side.files.items():
            if needed(text := blob.text or ""):
                lines.add(text)
            texts.setdefault(file, text)
        for data in side.data.values():
            for _, text in strings(data):
                lines.add(text, whole=False)
    for file, data in state.data.items():
        if data != base.data.get(file):
            state.data[file] = lines.table(data, _joined(base.data.get(file), other.data.get(file)))
    # A new file can be an old one with another name.
    gone = (texts[f] for f in base.files if f not in state.files)
    gone = "\n".join(text for text in gone if needed(text))
    gone = "\n".join(newer.get(line, line) for line in gone.split("\n"))
    # A new file can also be the copy of a file with changes, so the new files come last.
    for file in sorted(state.files, key=lambda f: (f not in texts, f)):
        blob = state.files[file]
        if blob.text and blob != base.files.get(file):
            text = lines.keep(blob.text, texts.get(file, gone))
            state.files[file] = replace(blob, content=text.encode())
            lines.add(text)


def _joined(first: Any, second: Any) -> Any:
    """Two tables as one. The first one wins."""
    if not (isinstance(first, Mapping) and isinstance(second, Mapping)):
        return second if first is None else first
    names = dict.fromkeys([*first, *second])
    return {name: _joined(first.get(name), second.get(name)) for name in names}


def _for_us(choice: Any, machine: Machine, store: Store) -> bool:
    """Item and Choice both have systems and a role."""
    systems = {"linux", "wsl"} if machine.os == "wsl" else {machine.os}
    return (not choice.systems or bool(systems & set(choice.systems))) and (
        not choice.role or choice.role in store.local.roles
    )


def _one(
    reader: "_Reader", local: Local, item: Item, store: Store, stopped: Mapping, side: Side
) -> None:
    hook = item.key[:1] == ("hooks",) and len(item.key) == 5
    address = (item.file, item.key[:2] if hook else item.key)
    if hook and side.private:
        return
    if item.error:
        local.held[item.file, ()] = item.error
        local.stopped.add((item.file, ()))
        local.broken.add(item.tool)
    elif item.cls is SyncClass.NEVER and item.note == UNCHANGED:
        local.default.add(item.file)
        return  # the default of Herdr, so a version from the repository can replace it
    elif not side.mine(item):
        if hook:
            reader.own_hook(item)
        else:
            local.held[reader.portable(address)] = _NOTES.get(item.cls, IN_PRIVATE)
    elif not _for_us(item, reader.machine, store):
        local.held[reader.portable(address)] = OTHER_MACHINES
    elif item.place in stopped:
        local.held[reader.portable(address)] = stopped[item.place]
        local.stopped.add(reader.portable(address))
    elif Path(item.path).is_absolute():
        local.held[address] = "is outside the home folder"
    elif not item.path.startswith(extensions.AREA) and refusal(address):
        local.held[reader.portable(address)] = refusal(address)
    else:
        try:
            reader.read(item)
        except (RoundTripError, DocumentError, OSError) as error:
            text = str(error) if not isinstance(error, OSError) else "cannot read the file"
            local.held[reader.portable(address)] = text
            local.stopped.add(reader.portable(address))
            local.broken.add(item.tool)  # nobody can tell which files it names


class _Reader:
    def __init__(
        self, machine: Machine, report: Report, values: Values, local: Local, flags: State
    ):
        self.machine, self.values, self.local, self.flags = machine, values, local, flags
        self.known = Placeholders(values.secrets)
        self.secrets: dict[str, list] = {}
        for secret in report.secrets:
            self.secrets.setdefault(secret.item.file, []).append(secret)
        self.hooks: dict[str, dict[int, dict]] = {}

    def text(self, text: str) -> str:
        return capture_piece(text, self.values.variables, self.known, {})

    def portable(self, address: Address) -> Address:
        return address[0], tuple(self.text(k) for k in address[1])

    def value(self, item: Item, value: Any, key: tuple[str, ...]) -> Any:
        found = self.secrets.get(item.file, [])
        return capture_item(value, key, self.values.variables, self.known, found)

    def see(self, file: Path) -> None:
        self.local.seen.setdefault(file, fingerprint_of(file))

    def read(self, item: Item) -> None:
        file, state = locate(self.machine, item), self.local.state
        self.see(file)
        if item.key[:1] == ("hooks",) and len(item.key) == 5:
            self.hook(item)
        elif item.key:
            state.put(
                self.portable((item.file, item.key)),
                self.value(item, value_of(self.machine, item), item.key),
            )
        elif item.link_target:
            state.files[item.file] = Blob(link=self.text(item.link_target.replace("\\", "/")))
        elif is_data(item.file):
            state.put((item.file, ()), self.document(item, file))
        else:
            for name, path in files_of(self.machine, item):
                self.see(path)
                place = f"{item.file}/{name}" if name else item.file
                if reason := refusal((place, ())):
                    raise RoundTripError(f"{name or item.path} {reason}")
                state.files[place] = self.blob(place, path)

    def document(self, item: Item, file: Path) -> Any:
        if item.file == "herdr-app/keys.json":
            changes = app_key_changes(file, Shipped(self.machine)) or {}
            removed = {s: dict.fromkeys(k, True) for s, k in changes.get("remove", {}).items()}
            data = {k: v for k, v in (("set", changes.get("set")), ("remove", removed)) if v}
        else:
            data = load(file, kind_of(item.file)).data
        data = self.value(item, data, ())
        if item.file == "claude/keybindings.json":
            data = _contexts(data)
        return data or MISSING

    def blob(self, place: str, file: Path) -> Blob:
        content = file.read_bytes()
        text = decode(content)
        if text is not None:
            content = self.text(text).encode()
        if self.machine.os == "windows" or os.name == "nt":
            known = self.flags.files.get(place)
            return Blob(content, bool(known and known.executable))
        return Blob(content, bool(file.stat().st_mode & stat.S_IXUSR))

    def hook(self, item: Item) -> None:
        _, event, group, _, _ = item.key
        entry = self._group(item, self.hooks.setdefault(event, {}), int(group))
        entry["hooks"].append(self.value(item, value_of(self.machine, item), item.key))

    def _group(self, item: Item, groups: dict, number: int) -> dict:
        if number not in groups:
            live = value_of(self.machine, replace(item, key=item.key[:3]))
            rest = {k: v for k, v in live.items() if k != "hooks"}
            groups[number] = {**self.value(item, rest, item.key[:3]), "hooks": []}
        return groups[number]

    def own_hook(self, item: Item) -> None:
        """Hooks of this machine keep their live form."""
        _, event, _, _, _ = item.key
        group = value_of(self.machine, replace(item, key=item.key[:3]))
        rest = {k: v for k, v in group.items() if k != "hooks"}
        hook = value_of(self.machine, item)
        self.local.own_hooks.setdefault(event, []).append({**rest, "hooks": [hook]})


def _contexts(data: Mapping) -> dict:
    result: dict[str, dict] = {}
    blocks = data.get("bindings")
    for block in blocks if isinstance(blocks, list) else []:
        if isinstance(block, Mapping) and isinstance(block.get("bindings"), Mapping):
            result.setdefault(str(block.get("context", "Global")), {}).update(block["bindings"])
    return {context: bindings for context, bindings in result.items() if bindings}


# Write.


@dataclass
class Write:
    """One live file and its new content, made from the content at the time of the write."""

    file: str
    path: Path
    build: Callable[[bytes | None], bytes | None] | None  # None means that a link is written
    link: str = ""
    executable: bool = False
    private: bool = False
    expected: str = ""
    shared: tuple[str, ...] = ()  # only these keys count, because the file changes all the time


class Writer:
    def __init__(self, machine: Machine, local: Local, target: State, values: Values):
        self.machine, self.local, self.target, self.values = machine, local, target, values
        # One folder for each plugin. A search for each file can find another copy between
        # two writes.
        self.plugins = extensions.find(machine).folders

    def path(self, file: str) -> Path:
        tool, _, path = file.partition("/")
        if path.startswith(extensions.AREA + "/"):
            _, name, *rest = path.split("/")
            managed = extensions.claude_folder(self.machine) / extensions.FOLDER / name
            return self.plugins.get(name, managed).joinpath(*rest)
        place = locate(self.machine, Item(tool, path, SyncClass.SYNC))
        # A shared file can be a link to a dotfiles folder. The link stays.
        return Path(os.path.realpath(place)) if file in SHARED_FILES else place

    def plan(self, file: str, addresses: Iterable[Address]) -> Write:
        path = self.path(file)
        self._check_parents(file, path)
        now = fingerprint_of(path)
        # Windows takes `Style.md` and `style.md` for one path, so the old name can be in `seen`.
        expected = now if self.renamed(file) else self.local.seen.get(path, now)
        if not is_data(file):
            return self._file(file, path, expected)
        values = {a: self._live_value(a) for a in addresses}
        old = {a: self.local.state.get(a) for a in values}
        shared = file == "claude/.claude.json"

        def build(content: bytes | None) -> bytes | None:
            return self._data(file, content, values, old, check=shared)

        names = tuple(sorted({k[0] for _, k in values})) if shared else ()
        private = shared or "${aisync:secret:" in repr(list(self.target.under((file, ()))))
        build(path.read_bytes() if path.is_file() else None)  # find each problem now
        return Write(file, path, build, private=private, expected=expected, shared=names)

    def source_of_plugin(self, unit: Address) -> str:
        """A pull must not delete the folder where the user develops a plugin."""
        _, area, *rest = unit[0].split("/")
        if area != extensions.AREA or any(True for _ in self.target.under(unit)):
            return ""
        folder = self.plugins.get(rest[0])
        if folder and folder.parent != extensions.claude_folder(self.machine) / extensions.FOLDER:
            return "is gone from the repository. This machine has its source, so delete it by hand"
        return ""

    def in_the_way(self, file: str) -> bool:
        """True if something is at this place that the comparison did not see. That can be a
        name in another case, a link, or a file that does not sync."""
        blob, path = self.target.files.get(file), self.path(file)
        if not os.path.lexists(path) or file in SHARED_FILES or self.renamed(file):
            return False
        if is_data(file):
            new = file in self.target.data and file not in self.local.state.data
            return new and not still_there(path, self.machine.home)
        if blob is None or file in self.local.state.files:
            return False
        if any(file == d or file.startswith(d + "/") for d in self.local.default):
            return False
        if blob.link or path.is_symlink() or not path.is_file():
            return True
        text = blob.text
        with suppress(MissingSecrets, MissingVariables):
            content = blob.content if text is None else self.values.render(text).encode()
            return path.read_bytes().replace(b"\r\n", b"\n") != content.replace(b"\r\n", b"\n")
        return True

    def renamed(self, file: str) -> str:
        """The old name of a file, if the target has it in another case only. On macOS and
        Windows, both names are the same file."""
        gone = self.local.state.names() - self.target.names()
        return next((old for old in gone if folded(old) == folded(file)), "")

    def _check_parents(self, file: str, path: Path) -> None:
        if file.split("/")[1] == "~" or file in SHARED_FILES:
            return
        depth = len(file.split("/")) - 2
        for parent in list(path.parents)[:depth]:
            if parent.is_symlink():
                raise WriteError(f"{parent.name} is a link to another folder")
            if parent.exists() and not parent.is_dir():
                raise WriteError(f"{parent.name} is a file and not a folder")

    def _file(self, file: str, path: Path, expected: str) -> Write:
        blob = self.target.get((file, ()))
        if path.is_dir() and not path.is_symlink():
            raise WriteError("a folder with this name exists")
        if blob is MISSING:
            return Write(file, path, lambda _: None, expected=expected)
        if blob.link:
            return Write(file, path, None, link=self.values.render(blob.link), expected=expected)
        if self.in_the_way(file):
            raise WriteError(IN_THE_WAY)
        text = blob.text
        content = blob.content if text is None else self.values.render(text).encode()

        def build(old: bytes | None) -> bytes:
            crlf = old is not None and b"\r\n" in old and not content.startswith(b"#!")
            return content.replace(b"\n", b"\r\n") if crlf and text is not None else content

        secret = text is not None and "${aisync:secret:" in text
        return Write(file, path, build, "", blob.executable, secret, expected)

    def _live_value(self, address: Address) -> Any:
        value = self.target.get(address)
        return value if value is MISSING else map_strings(value, self.values.render)

    def _data(self, file, content, values, old, *, check: bool) -> bytes | None:
        try:
            text = "" if content is None else content.decode("utf-8-sig")
            document = parse(text or ("" if file.endswith(".toml") else "{}"), kind_of(file))
        except (DocumentError, UnicodeDecodeError):
            raise WriteError("the live file does not parse") from None
        if file == "claude/keybindings.json":
            self._bindings(document.data)
        elif file == "herdr-app/keys.json":
            self._app_keys(document.data, exists=content is not None)
        else:
            for (_, key), value in values.items():
                live = tuple(self.values.render(k) for k in key)
                if check:
                    before = old[file, key]
                    before = (
                        before if before is MISSING else map_strings(before, self.values.render)
                    )
                    now = lookup(document.data, live)
                    if not equal(now, before):
                        raise WriteError("the file changed during the pull. Run the pull again")
                if live[:1] == ("hooks",) and len(live) == 2:
                    own = self.local.own_hooks.get(key[1], [])
                    value = [*own, *(value if value is not MISSING else [])] or MISSING
                _change(document.data, live, value)
            if not document.data and file not in SHARED_FILES:
                return None  # each key of a whole file is gone, so the file goes too
        document.final_newline = document.final_newline or content is None
        result = document.dump()
        try:
            again = parse(result, kind_of(file)).data
        except DocumentError:
            again = None
        if again is None or not same(again, document.data):
            raise WriteError("the new content does not parse")
        return result.encode()

    def _bindings(self, data: Any) -> None:
        wanted = self.target.data.get("claude/keybindings.json", {})
        wanted = map_strings(wanted, self.values.render)
        blocks = data.get("bindings") if isinstance(data.get("bindings"), list) else []
        order = [str(b.get("context", "Global")) for b in blocks if isinstance(b, Mapping)]
        names = [c for c in dict.fromkeys((*order, *wanted)) if c in wanted]
        data["bindings"] = [{"context": c, "bindings": wanted[c]} for c in names]

    def _app_keys(self, data: Any, *, exists: bool) -> None:
        default = Shipped(self.machine).default_keys(data) if exists else None
        if default is None:
            raise WriteError("the default keys are not known. Start the Herdr app one time first")
        change = map_strings(self.target.data.get("herdr-app/keys.json", {}), self.values.render)
        keys = apply_difference(default, change)
        data.clear()
        data.update(keys)


def _change(data: Any, key: tuple[str, ...], value: Any) -> None:
    if not key:  # the complete file
        data.clear()
        data.update({} if value is MISSING else value)
        return
    top, parents = data, key[:-1]
    for part in parents:
        if not isinstance(data.get(part), Mapping):
            if value is MISSING:
                return
            data[part] = {}
        data = data[part]
    if value is not MISSING:
        data[key[-1]] = value
    elif key[-1] in data:
        del data[key[-1]]
        if not data and parents:
            _change(top, parents, MISSING)  # an empty table can be an error for the tool


def execute(write: Write, snapshot: Snapshot, copies: dict[str, str], before: Before) -> None:
    """Write one file in one step, if nothing changed it after the read."""
    path = write.path
    try:
        if not write.shared and fingerprint_of(path) != write.expected:
            raise WriteError("the file changed during the pull. Run the pull again")
        old = path.read_bytes() if path.is_file() else None
        now = fingerprint_of(path)
        before.record(path, write.shared, now)
        snapshot.record(path, write.shared, now)
        snapshot.keep_ours(*before.known(path))
        made = [p for p in (path.parent, *path.parent.parents) if not p.exists()]
        if write.build is None:
            path.parent.mkdir(parents=True, exist_ok=True)
            _link(write, copies)
        else:
            new = write.build(old)
            if new is None:
                path.unlink(missing_ok=True)
            else:
                path.parent.mkdir(parents=True, exist_ok=True)
                replace_file(path, new, executable=write.executable, private=write.private)
        snapshot.done(path, fingerprint_of(path), made)
        before.wrote(path, fingerprint_of(path), made)
    except UnicodeError:
        before.failed(path)
        raise WriteError("the content is not valid text") from None
    except PermissionError:
        before.failed(path)
        raise WriteError("no access, or another program has the file open") from None
    except OSError as error:
        before.failed(path)
        raise WriteError(f"cannot write the file: {error.strerror}") from None


def replace_file(path: Path, content: bytes, *, executable: bool, private: bool) -> None:
    """The new file gets the permissions of the old one."""
    if path.is_file() and not path.is_symlink():
        mode = stat.S_IMODE(path.stat().st_mode)
    else:
        mode = 0o600 if private else 0o644
    mode = (mode & ~0o077) if private else mode
    if path.suffix not in (".json", ".toml"):
        mode = mode | ((mode & 0o444) >> 2) if executable else mode & ~0o111
    handle, name = tempfile.mkstemp(dir=path.parent, prefix=".aisync-")
    try:
        with os.fdopen(handle, "wb") as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(name, mode)
        if private and os.name == "nt":
            restrict(name)
        os.replace(name, path)
    except BaseException:
        Path(name).unlink(missing_ok=True)
        raise


def _link(write: Write, copies: dict[str, str]) -> None:
    """Windows allows links only with a special right. Without it, write a copy."""
    path = write.path
    goal = Path(write.link)
    source = goal if goal.is_absolute() else path.parent / goal
    if path.is_symlink() or path.is_file():
        path.unlink()
    try:
        path.symlink_to(goal, target_is_directory=source.is_dir())
        copies.pop(write.file, None)
    except OSError:
        if not source.is_file():
            kind = "the target is a folder" if source.is_dir() else "the target does not exist"
            raise WriteError(f"this system does not allow links, and {kind}") from None
        shutil.copyfile(source, path)
        copies[write.file] = write.link


def links_from_copies(
    machine: Machine, local: Local, copies: Mapping[str, str], base: State
) -> None:
    """A copy that stands for a link counts as the link, until somebody edits the copy."""
    for file in copies:
        blob, known = local.state.files.get(file), base.files.get(file)
        if blob is None or known is None or not known.link:
            continue
        tool, _, path = file.partition("/")
        place = locate(machine, Item(tool, path, SyncClass.SYNC))
        goal = Path(copies[file])
        source = goal if goal.is_absolute() else place.parent / goal
        if source.is_file() and source.read_bytes() == place.read_bytes():
            local.state.files[file] = known


def unknown_values(state: State, area: Address, values: Values) -> tuple[set[str], set[str]]:
    """Names of secrets and variables that an area needs and this machine does not have."""
    secrets: set[str] = set()
    variables: set[str] = set()

    def render(text: str) -> str:
        try:
            values.render(text)
        except MissingSecrets as error:
            secrets.update(error.names)
        except MissingVariables as error:
            variables.update(error.names)
        return text

    for _, value in state.under(area):
        if isinstance(value, Blob):
            render(value.link or value.text or "")
        else:
            map_strings(value, render)
    return secrets, variables


def always_hold(finding: Any) -> bool:
    return finding.severity is Severity.BLOCK and finding.check in ALWAYS_HOLD


def still_there(path: Path, top: Path) -> bool:
    """True if exactly this name exists. An error other than `not found` counts as yes."""
    try:
        path.lstat()
        while path != top and path != path.parent:
            names = {unicodedata.normalize("NFC", n) for n in os.listdir(path.parent)}
            if unicodedata.normalize("NFC", path.name) not in names:
                return False  # the disk finds a name in another case too
            path = path.parent
    except (FileNotFoundError, NotADirectoryError):
        return False
    except OSError:
        return True
    return True


def as_shown(state: State, area: Address, values: Values) -> State:
    """The real folders in place of the variables. Secrets stay names."""

    def render(text: str) -> str:
        try:
            return values.variables.render(text)
        except MissingVariables:
            return text

    result = State()
    for file, value in state.under(area):
        if isinstance(value, Blob):
            text = value.text
            content = value.content if text is None else render(text).encode()
            value = Blob(content, value.executable, render(value.link))
        else:
            value = map_strings(value, render)
        result.put((file, area[1]), value)
    return result


def rendered(state: State, area: Address, values: Values) -> str:
    """Live text for a hash, with secret names in place of the values."""

    def render(text: str) -> str:
        try:
            return values.variables.render(text)
        except MissingVariables:
            return text

    parts = []
    for file, value in state.under(area):
        if isinstance(value, Blob):
            text = value.text
            body = digest(value.content) if text is None else render(text)
            parts.append([file, value.executable, render(value.link), body])
        else:
            parts.append([file, map_strings(value, render)])
    return json.dumps(parts, sort_keys=True, ensure_ascii=False, default=repr)
