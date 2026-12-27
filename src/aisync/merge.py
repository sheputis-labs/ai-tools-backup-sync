"""Three-way merge of the live, the stored, and the last synced configuration."""

import json
import subprocess
import tempfile
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .policy import unit_of
from .programs import required
from .state import MISSING, Address, Blob, State, covers, equal, is_data

_RULE_LISTS = {"allow", "deny", "ask", "additionalDirectories"}


@dataclass(frozen=True)
class Conflict:
    """For a folder, the address is the unit, and the three values are not in use."""

    address: Address
    base: Any = field(repr=False)
    local: Any = field(repr=False)
    remote: Any = field(repr=False)
    folder: bool = False


@dataclass
class Merged:
    state: State = field(default_factory=State)
    incoming: list[Address] = field(default_factory=list)  # the live side needs a change
    outgoing: list[Address] = field(default_factory=list)  # the repository needs a change
    conflicts: list[Conflict] = field(default_factory=list)


def whole_folders(
    merged: Merged, base: State, sides: dict[str, State], keep: str, unit_of: Callable
) -> None:
    """Two different skills can have the same name. Without a common version, their files
    must not mix, so the complete folder is one conflict."""
    found = {unit_of(c.address): None for c in merged.conflicts if unit_of(c.address) != c.address}
    for unit in found:
        if unit[1] or any(True for _ in base.under(unit)):
            continue
        merged.state.take(sides[keep], unit)
        merged.incoming = [a for a in merged.incoming if not covers(unit, a)]
        merged.outgoing = [a for a in merged.outgoing if not covers(unit, a)]
        merged.conflicts = [c for c in merged.conflicts if not covers(unit, c.address)]
        merged.conflicts.append(Conflict(unit, MISSING, MISSING, MISSING, folder=True))


def is_set(address: Address) -> bool:
    """Lists in which the order has no meaning."""
    file, key = address
    if file != "claude/settings.json" or len(key) != 2:
        return False
    return key[0] == "hooks" or (key[0] == "permissions" and key[1] in _RULE_LISTS)


def _is_one_item(address: Address) -> bool:
    """True for a table that makes no sense in parts, for example a theme or an MCP server."""
    file, key = address
    return unit_of((file, (*key, "x"))) == unit_of(address) and key[:1] != ("permissions",)


def merge3(base: State, local: State, remote: State, *, keep: str) -> Merged:
    """`keep` names the side that the result has at a conflict: local or remote."""
    result = Merged()
    merge = _Merge(result, keep)
    for file in sorted(local.names() | remote.names()):
        address = (file, ())
        node = merge.node if is_data(file) else merge.blob
        value = node(address, *(side.get(address) for side in (base, local, remote)))
        if value is not MISSING:
            result.state.put(address, value)
    return result


class _Merge:
    def __init__(self, result: Merged, keep: str):
        self.result = result
        self.keep = keep

    def leaf(self, address: Address, base: Any, local: Any, remote: Any) -> Any:
        if equal(local, remote):
            return local
        if equal(local, base):
            self.result.incoming.append(address)
            return remote
        if equal(remote, base):
            self.result.outgoing.append(address)
            return local
        self.result.conflicts.append(Conflict(address, base, local, remote))
        return local if self.keep == "local" else remote

    def blob(self, address: Address, base: Any, local: Any, remote: Any) -> Any:
        sides = (base, local, remote)
        changed = not (equal(local, base) or equal(remote, base) or equal(local, remote))
        if changed and all(isinstance(s, Blob) and s.text is not None for s in sides):
            text, clean = merge_text(base.text, local.text, remote.text)
            if clean and not any(s.link for s in sides):
                flags = (base.executable, local.executable, remote.executable)
                flag = flags[2] if flags[1] == flags[0] else flags[1]
                merged = Blob(text.encode(), flag)
                if merged != local:
                    self.result.incoming.append(address)
                if merged != remote:
                    self.result.outgoing.append(address)
                return merged
        return self.leaf(address, base, local, remote)

    def node(self, address: Address, base: Any, local: Any, remote: Any) -> Any:
        if equal(local, remote):
            return local
        sides = (local, remote)
        if is_set(address) and all(s is MISSING or isinstance(s, list) for s in sides):
            return self.set(address, base if isinstance(base, list) else [], local, remote)
        gone = isinstance(base, Mapping) and any(s is MISSING for s in sides)
        if gone and _is_one_item(address):
            here = local if remote is MISSING else remote
            if not equal(here, base):  # one side deleted the table, and the other one changed it
                return self.leaf(address, base, local, remote)
        if any(isinstance(s, Mapping) and s for s in sides) and all(
            s is MISSING or isinstance(s, Mapping) for s in sides
        ):
            return self.table(address, base, local, remote)
        return self.leaf(address, base, local, remote)

    def table(self, address: Address, base: Any, local: Any, remote: Any) -> Any:
        parts = [s if isinstance(s, Mapping) else {} for s in (base, local, remote)]
        result = {}
        for name in dict.fromkeys((*parts[1], *parts[2])):
            values = (part.get(name, MISSING) for part in parts)
            value = self.node((address[0], (*address[1], name)), *values)
            if value is not MISSING:
                result[name] = value
        return result or MISSING

    def set(self, address: Address, base: list, local: Any, remote: Any) -> Any:
        old = {_id(x) for x in base}
        here = {_id(x): x for x in (local if local is not MISSING else [])}
        there = {_id(x): x for x in (remote if remote is not MISSING else [])}
        result = {k: x for k, x in here.items() if k in there or k not in old}
        result |= {k: x for k, x in there.items() if k not in here and k not in old}
        if result.keys() != here.keys():
            self.result.incoming.append(address)
        if result.keys() != there.keys():
            self.result.outgoing.append(address)
        if not result and MISSING in (local, remote):
            return MISSING
        return list(result.values())


def _id(value: Any) -> str:
    return json.dumps(value, sort_keys=True, ensure_ascii=False, default=repr)


def merge_text(base: str, local: str, remote: str) -> tuple[str, bool]:
    """The merged text, and False if it holds conflict markers."""
    with tempfile.TemporaryDirectory() as folder:  # mode 0700
        names = []
        for name, text in (("local", local), ("base", base), ("remote", remote)):
            file = Path(folder, name)
            file.write_bytes(text.encode())
            names.append(str(file))
        labels = [
            part for name in ("this machine", "last sync", "repository") for part in ("-L", name)
        ]
        command = [required("git"), "merge-file", "-p", *labels, *names]
        result = subprocess.run(command, capture_output=True, timeout=60, check=False, cwd=folder)
    if not 0 <= result.returncode < 128:
        return local, False
    return result.stdout.decode(), result.returncode == 0
