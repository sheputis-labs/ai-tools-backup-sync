"""The repository content as one state for this machine, and the way back into its layers.

A binding with Cmd is stored as it is on the Mac. Another system sees it through the key map
that the user confirmed, or not at all.
"""

import json
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import replace
from typing import Any

from .documents import Document
from .keys import KeyMap, map_data, read_bindings
from .layers import Edit, apply_edit, layer_prefixes, merge, plan_edits
from .machine import Machine
from .policy import folded, refusal, spelled
from .repository import Tree
from .state import (
    MISSING,
    SHARED_FILES,
    Address,
    Blob,
    State,
    StateError,
    copy,
    covers,
    equal,
    is_data,
    kind_of,
    lookup,
    read_document,
    to_text,
)
from .store import Store

FLAGS = "files.json"  # executable files and links, because Windows cannot store them in a file
KEY_FILES = {
    "claude/keybindings.json": "claude",
    "herdr/config.toml": "herdr",
    "herdr-app/keys.json": "herdr-app",
}


def _inside(areas: Sequence[Address], file: str) -> bool:
    return any(not key and covers((area, ()), (file, ())) for area, key in areas)


def key_system(machine: Machine) -> str:
    """WSL programs get the keys of a Windows keyboard."""
    return "windows" if machine.os == "wsl" else machine.os


def key_shape(file: str, data: Mapping) -> dict:
    """The data in the form that the key module reads."""
    if file == "claude/keybindings.json":
        return {"bindings": [{"context": c, "bindings": b} for c, b in data.items()]}
    if file == "herdr-app/keys.json":
        return dict(data.get("set", {}))
    return {"keys": data.get("keys", {})}


def for_system(file: str, data: Mapping, system: str, keymap: KeyMap | None) -> dict:
    if system == "macos" or file not in KEY_FILES:
        return dict(data)
    result, _ = map_data(KEY_FILES[file], key_shape(file, data), system, keymap)
    if file == "claude/keybindings.json":
        blocks = {b["context"]: b["bindings"] for b in result["bindings"]}
        return {context: bindings for context, bindings in blocks.items() if bindings}
    if file == "herdr-app/keys.json":
        kept = {section: bindings for section, bindings in result.items() if bindings}
        return {"set": kept} if kept else {}
    rest = {k: v for k, v in data.items() if k != "keys"}
    return rest | ({"keys": result["keys"]} if result["keys"] else {})


class Remote:
    def __init__(
        self,
        tree: Tree,
        machine: Machine,
        store: Store,
        layers: list[str] | None = None,
        place: Callable[[Address], int] | None = None,
        synced: Iterable[str] = (),
    ):
        """`layers` names other layers than those of the portable repository. `place` gives
        the layer for a new item. `synced` names the files that this machine synced before."""
        self.tree = dict(tree)
        self.machine, self.store = machine, store
        self.layers, self.place = layers, place
        self.prefixes = layers or layer_prefixes(machine.os, store.local.roles)
        self.refused: list[tuple[Address, str]] = []
        self.spelling: dict[str, str] = {}  # how macOS and Windows write a file or a folder
        self.crowded: set[str] = set()  # places with a second name in another case
        self.synced = {folded(file) for file in synced}
        self.stored: dict[str, str] = {}  # files with another name in the repository than here
        self.skipped: dict[str, list[str]] = {}  # bindings that this system does not get
        self.state = self._effective()

    def _flags(self, prefix: str) -> dict:
        try:
            flags = json.loads(self.tree.get(f"{prefix}/{FLAGS}", b"{}"))
            return {
                "executable": list(flags.get("executable", [])),
                "links": dict(flags.get("links", {})),
            }
        except (ValueError, TypeError, AttributeError):
            raise StateError(f"{prefix}/{FLAGS} in the repository is not valid") from None

    def _documents(self, file: str) -> list[Document]:
        empty = "" if kind_of(file) == "toml" else "{}"
        contents = (self.tree.get(f"{p}/{file}", empty.encode()) for p in self.prefixes)
        documents = []
        for content in contents:
            try:
                documents.append(read_document(file, content.decode("utf-8")))
            except UnicodeDecodeError:
                raise StateError(f"{file} in the repository is not text") from None
        return documents

    def _keymap(self, file: str) -> KeyMap | None:
        return self.store.keymap(KEY_FILES.get(file, ""), key_system(self.machine))

    def _views(self, file: str, documents: Sequence[Document]) -> list[dict]:
        """The layers as this machine sees them. Only the base can need a key map."""
        plain = [merge([d.data]) for d in documents]
        if self.layers is None:
            system, keymap = key_system(self.machine), self._keymap(file)
            if file in KEY_FILES and system != "macos":
                _, skipped = map_data(KEY_FILES[file], key_shape(file, plain[0]), system, keymap)
                if skipped:
                    self.skipped[file] = skipped
            plain[0] = for_system(file, plain[0], system, keymap)
        return plain

    def _effective(self) -> State:
        state, data_files = State(), set()
        for prefix in self.prefixes:
            flags = self._flags(prefix)
            # In a fixed order, because the first one of two names that differ in case wins.
            for name, content in sorted(self.tree.items()):
                file = name.removeprefix(prefix + "/")
                if file in (name, FLAGS):
                    continue
                if is_data(file):
                    data_files.add(file)
                else:
                    self._add(state, file, Blob(content, file in flags["executable"]))
            for file, target in flags["links"].items():
                self._add(state, file, Blob(link=str(target)))
        for file in sorted(data_files):
            data = merge(self._views(file, self._documents(file)))
            data = self._allowed(file, data, ())
            if data:
                state.data[file] = copy(data)
        return state

    def _add(self, state: State, file: str, blob: Blob) -> None:
        reason = refusal((file, ()))
        if not reason and self.machine.os in ("macos", "windows"):
            reason = self._other_case(file)
            name = spelled(file, self.spelling)
            free = name not in state.files or self.stored.get(name) == file
            if reason and free and folded(file) in self.synced:
                # The folder has two names there. Without this, a pull deletes the file here.
                self._other_case(name)  # the folder can hold two names itself
                self.stored[name] = file
                state.files[name] = blob
                return
        if reason:
            self.refused.append(((file, ()), reason))
        else:
            self.stored.pop(file, None)
            state.files[file] = blob

    def _other_case(self, file: str) -> str:
        """The reason to leave a file out if its name, or the name of its folder, is here in
        another case. On macOS and Windows, both names are one place."""
        parts = file.split("/")
        places = ["/".join(parts[:end]) for end in range(1, len(parts) + 1)]
        for place in places:
            first = self.spelling.get(folded(place), place)
            if first != place:
                self.crowded.add(folded(place))
                return f"differs from {first} only in case"
        self.spelling |= {folded(place): place for place in places}
        return ""

    def _allowed(self, file: str, data: Mapping, key: tuple[str, ...]) -> dict:
        """Leave out each key that must not come from a repository."""
        if not key and (reason := refusal((file, ()))):
            self.refused.append(((file, ()), reason))
            return {}
        if file not in SHARED_FILES or len(key) > 1:
            return dict(data)
        result = {}
        for name, value in data.items():
            address = (file, (*key, name))
            reason = refusal(address)
            if reason:
                self.refused.append((address, reason))
            elif isinstance(value, Mapping) and value:
                inner = self._allowed(file, value, address[1])
                if inner:
                    result[name] = inner
            else:
                result[name] = value
        return result

    # The way back.

    def update(self, new: State) -> Tree:
        """Put a new state into the layers. The result gives the same state on this machine."""
        for file in sorted(self.state.names() | new.names()):
            old_value, value = self.state.get((file, ())), new.get((file, ()))
            if equal(old_value, value):
                continue
            if is_data(file):
                self._write_data(file, {} if value is MISSING else value)
            else:
                self._write_blob(file, value)
        names = (self.tree, self.machine, self.store, self.layers, self.place, self.synced)
        again = Remote(*names)
        for file in again.state.names() | new.names():
            if not equal(again.state.get((file, ())), new.get((file, ()))):
                raise StateError(f"cannot store the change of {file} in the layers")
        return self.tree

    def purge(self, areas: Sequence[Address]) -> Tree:
        """Remove areas from each layer, also from the layers of other machines."""
        for name in list(self.tree):
            parts = name.split("/")
            start = 1 if parts[0] == "base" else 3
            prefix, file = "/".join(parts[:start]), "/".join(parts[start:])
            if not file:
                continue
            if file == FLAGS:
                flags = self._flags(prefix)
                gone = [f for f in (*flags["executable"], *flags["links"]) if _inside(areas, f)]
                flags["executable"] = [f for f in flags["executable"] if f not in gone]
                flags["links"] = {f: t for f, t in flags["links"].items() if f not in gone}
                self._save_flags(prefix, flags)
            elif _inside(areas, file):
                del self.tree[name]
            elif keys := [key for f, key in areas if f == file and key]:
                state = State(data={file: copy(read_document(file, self.tree[name].decode()).data)})
                before = copy(state.data[file])
                for key in keys:
                    state.put((file, key), MISSING)
                if state.data.get(file) != before:
                    del self.tree[name]
                    if state.data.get(file):
                        self.tree[name] = to_text(file, state.data[file]).encode()
        return self.tree

    def _write_blob(self, file: str, value: Any) -> None:
        file = self.stored.get(file, file)
        flags = [self._flags(p) for p in self.prefixes]
        holders = [
            i
            for i, prefix in enumerate(self.prefixes)
            if f"{prefix}/{file}" in self.tree or file in flags[i]["links"]
        ]
        # A deletion leaves each layer. A change goes to the last layer that holds the file.
        touched = (
            holders
            if value is MISSING
            else [holders[-1] if holders else self._new_layer((file, ()))]
        )
        for index in touched:
            place, flag = f"{self.prefixes[index]}/{file}", flags[index]
            self.tree.pop(place, None)
            flag["links"].pop(file, None)
            flag["executable"] = [f for f in flag["executable"] if f != file]
            if value is not MISSING and value.link:
                flag["links"][file] = value.link
            elif value is not MISSING:
                self.tree[place] = value.content
                flag["executable"] += [file] if value.executable else []
            self._save_flags(self.prefixes[index], flag)

    def _new_layer(self, address: Address) -> int:
        return self.place(address) if self.place else 0

    def _save_flags(self, prefix: str, flags: dict) -> None:
        used = {"executable": sorted(flags["executable"]), "links": flags["links"]}
        used = {k: v for k, v in used.items() if v}
        if used:
            self.tree[f"{prefix}/{FLAGS}"] = (
                json.dumps(used, indent=2, sort_keys=True) + "\n"
            ).encode()
        else:
            self.tree.pop(f"{prefix}/{FLAGS}", None)

    def _write_data(self, file: str, new: Mapping) -> None:
        documents = self._documents(file)
        views, raw = self._views(file, documents), merge([documents[0].data])
        system_layer = sum(p.startswith("layers/os/") for p in self.prefixes)

        def route(key: tuple[str, ...], value: Any) -> int:
            if self.layers is not None:
                return self._new_layer((file, key))
            return system_layer if self._one_system(file, key, value) else 0

        for edit in plan_edits(views, new, route):
            mapped = edit.layer == 0 and not equal(
                lookup(raw, edit.key), lookup(views[0], edit.key)
            )
            if not mapped or lookup(views[0], edit.key) is MISSING:
                if edit.layer == 0 and not edit.delete and route(edit.key, edit.value):
                    edit = replace(edit, layer=system_layer)
                apply_edit(documents[edit.layer].data, edit)
            elif edit.delete:
                self._leave_out(file, raw, edit)
            else:
                apply_edit(documents[system_layer].data, replace(edit, layer=system_layer))
        for prefix, document in zip(self.prefixes, documents, strict=True):
            place = f"{prefix}/{file}"
            if document.data:
                document.final_newline = True
                document.indent = document.indent or 2
                self.tree[place] = document.dump().encode()
            else:
                self.tree.pop(place, None)

    def _one_system(self, file: str, key: tuple[str, ...], value: Any) -> bool:
        """Changes that have a meaning on this system only."""
        if file == "herdr-app/keys.json" and key[0] == "remove":
            return True  # each system has its own default keys
        if key_system(self.machine) == "macos" or file not in KEY_FILES:
            return False
        data = State()
        data.put((file, key), value)
        shape = key_shape(file, data.data[file])
        return any(b.uses("cmd") for b in read_bindings(KEY_FILES[file], shape))

    def _leave_out(self, file: str, raw: Mapping, edit: Edit) -> None:
        """A deleted binding that came through a key map. The Mac keeps it."""
        tool, system = KEY_FILES[file], key_system(self.machine)
        gone = {}
        for binding in read_bindings(tool, key_shape(file, raw)):
            if tool == "herdr":
                name = edit.key[1] if len(edit.key) > 1 else ""
                single = {"keys": {name: raw.get("keys", {}).get(name)}}
                hit = binding in read_bindings(tool, single)
            else:
                table = {binding.section: {binding.raw: binding.action}}
                alone = table if tool == "claude" else {"set": table}
                view = for_system(file, alone, system, self._keymap(file))
                hit = lookup(view, edit.key) is not MISSING
            if hit:
                gone[binding.id] = ""
        self.store.confirm(KeyMap(tool, system, {}, gone))
