"""Entries of lists in a configuration file, such as hooks and key bindings.

One entry can hold values of aisync and of the user, for example `{"matcher": "Bash",
"hooks": [...]}`. So these functions compare entries by their meaning, and not as a whole.
"""

import json
from collections.abc import Mapping
from typing import Any

from .state import MISSING, copy, equal

# Without one of these keys, an entry has no meaning, for example a server without a command.
MAIN = ("command", "url", "source", "prompt")


def main(entry: Any) -> dict:
    """What an entry starts or loads. A list with this name holds other entries, for example
    `[[keys.command]]` of Herdr."""
    if not isinstance(entry, Mapping):
        return {}
    return {n: entry[n] for n in MAIN if n in entry and not isinstance(entry[n], list)}


def _identity(entry: Any) -> dict:
    """Two entries of a list can start one program with other arguments, or with other keys."""
    found = main(entry)
    return found | {n: entry[n] for n in ("args", "key") if n in entry} if found else {}


def list_in(entry: Any, name: str) -> list:
    value = entry.get(name) if isinstance(entry, Mapping) else None
    return value if isinstance(value, list) else []


def within(entry: Any, entries: list) -> bool:
    return any(equal(entry, e) for e in entries)


def alike(one: Any, two: Any) -> bool:
    same = bool(main(one)) and equal(_identity(one), _identity(two))
    both = is_group(one) and is_group(two) and same_frame(one, two)
    return equal(one, two) or same or both


def same_frame(one: Any, two: Any) -> bool:
    """Two entries with the same plain values, and with lists or tables below the same names."""
    if not (isinstance(one, Mapping) and isinstance(two, Mapping)):
        return False
    sides = [{n: isinstance(v, (list, Mapping)) or v for n, v in e.items()} for e in (one, two)]
    return any(v is True for v in sides[0].values()) and equal(*sides)


def carry(ours: Any, before: Mapping, after: Mapping) -> None:
    """Make the change between two tables in a third table."""
    for name in dict.fromkeys((*before, *after)):
        old, new, value = (t.get(name, MISSING) for t in (before, after, ours))
        if equal(old, new):
            continue
        if new is MISSING:
            ours.pop(name, None)
        elif isinstance(new, Mapping) and isinstance(value, Mapping):
            carry(value, old if isinstance(old, Mapping) else {}, new)
        elif isinstance(new, Mapping) and isinstance(old, Mapping):
            ours[name] = {}
            carry(ours[name], old, new)
        elif isinstance(new, list) and isinstance(old, list) and not main(after):
            ours[name] = _carry_list(value if isinstance(value, list) else [], old, new)
        else:
            ours[name] = copy(new)


def _carry_list(ours: list, old: list, new: list) -> list:
    result = []
    for entry in (e for e in ours if not is_group(e)):
        before, now = (next((e for e in s if alike(e, entry)), MISSING) for s in (old, new))
        if now is MISSING:
            if before is MISSING:
                result.append(entry)  # the user took it out earlier, so it must not come back
        elif within(now, old):
            result.append(entry)
        else:
            result.append(copy(now))  # this write changed it
    for entry in (e for e in new if not is_group(e)):
        if not within(entry, old) and not any(alike(entry, e) for e in result):
            result.append(copy(entry))
    sides = [groups(side) for side in (ours, old, new)]
    for name in dict.fromkeys(n for side in sides for n in side):
        mine, before, after = (side.get(name) for side in sides)
        some = after or before or mine or {}
        empty = {k: type(v)() if _holds(v) else v for k, v in some.items()}
        group = copy(mine or empty)
        carry(group, before or empty, after or empty)
        if any(_holds(v) and v for v in group.values()):
            result.append(group)
    return result


def _holds(value: Any) -> bool:
    return isinstance(value, (list, Mapping))


def is_group(entry: Any) -> bool:
    """An entry without a command of its own, and with lists or tables below it."""
    return isinstance(entry, Mapping) and not main(entry) and any(map(_holds, entry.values()))


def groups(entries: list) -> dict[str, dict]:
    """The groups by their plain values. Two groups with the same values become one."""
    result: dict[str, dict] = {}
    for entry in filter(is_group, entries):
        plain = {k: None if _holds(v) else v for k, v in entry.items()}
        name = json.dumps(plain, sort_keys=True, default=str)
        group = result.setdefault(name, {})
        for key, value in entry.items():
            if isinstance(value, list) and isinstance(group.get(key), list):
                group[key] = [*group[key], *copy(value)]
            elif isinstance(value, Mapping) and isinstance(group.get(key), Mapping):
                group[key] = {**group[key], **copy(value)}
            else:
                group[key] = copy(value)
    return result
