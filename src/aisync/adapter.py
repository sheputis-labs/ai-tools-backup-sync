"""Adapter data files, and the walk that turns rules into inventory items.

One algorithm covers folders and JSON or TOML documents. The first rule that matches a
path wins, and specific rules come before broad ones. A folder or table without its own
rule is opened if a rule names something below it. Everything else that has no rule gets
the class `ask`.
"""

import tomllib
from collections.abc import Iterator, Mapping
from dataclasses import dataclass, replace
from fnmatch import fnmatchcase
from importlib.resources import files
from pathlib import Path

from .documents import DocumentError, load
from .machine import Machine
from .model import Item, SyncClass

UNKNOWN = "not known to this version of aisync"


@dataclass(frozen=True)
class Rule:
    match: tuple[str, ...]
    cls: SyncClass
    group: str = "settings"
    note: str = ""
    executable: bool = False
    keys: str = ""  # "json" or "toml": classify each key and not the file
    install: str = ""
    locked: bool = False

    def fits(self, path: tuple[str, ...]) -> bool:
        return len(path) == len(self.match) and self.below(path)

    def below(self, path: tuple[str, ...]) -> bool:
        return all(fnmatchcase(p, m) for p, m in zip(path, self.match, strict=False))


@dataclass(frozen=True)
class Adapter:
    name: str
    title: str
    root: Mapping[str, str]
    paths: tuple[Rule, ...]
    keys: Mapping[str, tuple[Rule, ...]]  # file name to key rules

    def folder(self, machine: Machine) -> Path:
        moved = machine.env.get(self.root.get("env", ""))
        if moved:
            return machine.expand(moved)
        return machine.expand(self.root.get(machine.os, self.root["default"]))


def _rule(raw: dict) -> Rule:
    match = raw.pop("match")
    parts = tuple(match.split("/")) if isinstance(match, str) else tuple(match)
    return Rule(parts, SyncClass(raw.pop("class", "ask")), **raw)


def load_adapter(name: str) -> Adapter:
    raw = tomllib.loads((files("aisync") / "adapters" / f"{name}.toml").read_text("utf-8"))
    return Adapter(
        name,
        raw["title"],
        raw["root"],
        tuple(_rule(r) for r in raw["path"]),
        {name: tuple(_rule(r) for r in rules) for name, rules in raw.get("keys", {}).items()},
    )


def find(rules: tuple[Rule, ...], path: tuple[str, ...], *, container: bool = False) -> Rule | None:
    """The first rule that fits. For a container, None can mean: open it.

    An earlier rule for something below the container wins over a later rule for the
    container itself. Without this, a broad rule hides the specific one.
    """
    for rule in rules:
        if rule.fits(path):
            return rule
        if container and opens((rule,), path):
            return None
    return None


def opens(rules: tuple[Rule, ...], path: tuple[str, ...]) -> bool:
    return any(len(r.match) > len(path) and r.below(path) for r in rules)


def link_text(target: str) -> str:
    """Windows returns absolute link targets with the prefix for long paths."""
    if target.startswith("\\\\?\\UNC\\"):
        return "\\\\" + target[8:]
    return target.removeprefix("\\\\?\\")


def walk_folder(adapter: Adapter, root: Path, parent: tuple[str, ...] = ()) -> Iterator[Item]:
    folder = root.joinpath(*parent)
    for entry in sorted(folder.iterdir(), key=lambda p: p.name):
        path = (*parent, entry.name)
        folder_here = entry.is_dir() and not entry.is_symlink()
        rule = find(adapter.paths, path, container=folder_here)
        base = Item(adapter.name, "/".join(path), SyncClass.ASK, note=UNKNOWN)
        if entry.is_symlink():
            base = replace(base, link_target=link_text(str(entry.readlink())))
        if rule is None:
            if folder_here and opens(adapter.paths, path):
                yield from walk_folder(adapter, root, path)
            else:
                yield base
        elif rule.keys:
            yield from walk_file(adapter, entry, base, rule)
        else:
            yield _apply(base, rule)


def walk_file(adapter: Adapter, file: Path, base: Item, rule: Rule) -> Iterator[Item]:
    try:
        data = load(file, rule.keys).data
    except (DocumentError, OSError) as error:
        reason = str(error) if isinstance(error, DocumentError) else "cannot read the file"
        yield replace(base, note=reason, error=reason)
        return
    yield from walk_keys(adapter.keys[base.path], data, replace(base, group=rule.group))


def walk_keys(
    rules: tuple[Rule, ...], data: Mapping, base: Item, parent: tuple[str, ...] = ()
) -> Iterator[Item]:
    for name, value in data.items():
        key = (*parent, name)
        item = replace(base, key=key)
        rule = find(rules, key, container=isinstance(value, Mapping))
        if rule is not None:
            yield _apply(item, rule)
        elif isinstance(value, Mapping) and opens(rules, key):
            yield from walk_keys(rules, value, item, key)
        else:
            yield replace(item, cls=SyncClass.ASK, note=UNKNOWN)


def _apply(item: Item, rule: Rule) -> Item:
    return replace(
        item,
        cls=rule.cls,
        group=rule.group,
        note=rule.note,
        executable=rule.executable,
        install=rule.install,
        locked=rule.locked,
    )
