"""Layers: base, operating system, roles, machine. A later layer wins.

JSON and TOML data merge by key. A list is one value.
"""

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .documents import Document, set_path
from .portable import data_only, same


class LayerError(ValueError):
    pass


@dataclass(frozen=True)
class Edit:
    layer: int
    key: tuple[str, ...]
    value: Any = None
    delete: bool = False


def layer_folders(
    portable: Path, private: Path, os_name: str, roles: Sequence[str], machine_id: str
):
    """Folders from the first layer to the last. WSL also uses the Linux layer."""
    systems = ("linux", "wsl") if os_name == "wsl" else (os_name,)
    return [
        portable / "base",
        *(portable / "layers" / "os" / name for name in systems),
        *(portable / "layers" / "role" / role for role in roles),
        private / "layers" / "machine" / machine_id,
    ]


def merge(layers: Sequence[Mapping]) -> dict:
    result: dict = {}
    for layer in layers:
        _merge_into(result, data_only(layer))
    return result


def _merge_into(result: dict, layer: Mapping) -> None:
    for key, value in layer.items():
        old = result.get(key)
        if isinstance(old, dict) and isinstance(value, Mapping):
            _merge_into(old, value)
        else:
            result[key] = _copy(value)


def _copy(value: Any) -> Any:
    if isinstance(value, Mapping):
        return {k: _copy(v) for k, v in value.items()}
    return [_copy(v) for v in value] if isinstance(value, list) else value


def plan_edits(layers: Sequence[Mapping], new: Mapping) -> list[Edit]:
    """Edits that make the merged layers equal to `new`.

    A changed value goes to the last layer that holds it. A new key goes to the base. A
    deleted key leaves each layer, because an earlier value would come back otherwise.
    """
    edits: list[Edit] = []
    _plan(edits, layers, merge(layers), new, ())
    copies = [_copy(data_only(layer)) for layer in layers]
    for edit in edits:
        _apply(copies[edit.layer], edit)
    if not same(merge(copies), data_only(new)):
        raise LayerError("the change needs a decision, because two layers hold different types")
    return edits


def _plan(edits: list[Edit], layers, old: Mapping, new: Mapping, parent: tuple[str, ...]) -> None:
    for name in old:
        if name not in new:
            key = (*parent, name)
            edits += [Edit(i, key, delete=True) for i, data in enumerate(layers) if _has(data, key)]
    for name, value in new.items():
        key = (*parent, name)
        if name not in old:
            edits.append(Edit(0, key, _copy(value)))
        elif isinstance(value, Mapping) and isinstance(old[name], Mapping) and value and old[name]:
            _plan(edits, layers, old[name], value, key)
        elif not same(value, old[name]):
            last = max(i for i, data in enumerate(layers) if _has(data, key))
            if isinstance(old[name], Mapping) and not value:
                edits += [Edit(i, key, delete=True) for i, d in enumerate(layers) if _has(d, key)]
            edits.append(Edit(last, key, _copy(value)))


def _has(data: Any, key: tuple[str, ...]) -> bool:
    for part in key:
        if not isinstance(data, Mapping) or part not in data:
            return False
        data = data[part]
    return True


def _apply(data: Any, edit: Edit) -> None:
    if not edit.delete:
        set_path(data, edit.key, edit.value)
        return
    for part in edit.key[:-1]:
        data = data[part]
    del data[edit.key[-1]]


def write_back(documents: Sequence[Document], new: Mapping) -> set[int]:
    """Change the layer documents in place. Returns the numbers of the changed layers."""
    edits = plan_edits([d.data for d in documents], new)
    for edit in edits:
        _apply(documents[edit.layer].data, edit)
    return {edit.layer for edit in edits}


def text_layer(folders: Sequence[Path], path: str) -> int | None:
    """The last layer with this file. A text file replaces the earlier file completely."""
    found = [i for i, folder in enumerate(folders) if (folder / path).is_file()]
    return found[-1] if found else None
