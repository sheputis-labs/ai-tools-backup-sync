"""Layers: base, operating system, roles, machine. A later layer wins.

JSON and TOML data merge by key. A list is one value.
"""

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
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


def layer_prefixes(os_name: str, roles: Sequence[str]) -> list[str]:
    """Folders in the repository, from the first layer to the last. WSL also uses Linux."""
    systems = ("linux", "wsl") if os_name == "wsl" else (os_name,)
    return [
        "base",
        *(f"layers/os/{name}" for name in systems),
        *(f"layers/role/{role}" for role in dict.fromkeys(roles)),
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


Route = Callable[[tuple[str, ...], Any], int]


def plan_edits(layers: Sequence[Mapping], new: Mapping, route: Route | None = None) -> list[Edit]:
    """Edits that make the merged layers equal to `new`.

    A changed value goes to the last layer that holds it. A new key goes to the base,
    or to the layer that `route` returns. A
    deleted key leaves each layer, because an earlier value would come back otherwise.
    """
    edits: list[Edit] = []
    _plan(edits, layers, merge(layers), new, (), route)
    copies = [_copy(data_only(layer)) for layer in layers]
    for edit in edits:
        apply_edit(copies[edit.layer], edit)
    if not same(merge(copies), data_only(new)):
        raise LayerError("the change needs a decision, because two layers hold different types")
    return edits


def _plan(edits: list[Edit], layers, old: Mapping, new: Mapping, parent, route) -> None:
    for name in old:
        if name not in new:
            key = (*parent, name)
            edits += [Edit(i, key, delete=True) for i, data in enumerate(layers) if _has(data, key)]
    for name, value in new.items():
        key = (*parent, name)
        if name not in old:
            if route and isinstance(value, Mapping) and value:
                _plan(edits, layers, {}, value, key, route)
            else:
                edits.append(Edit(route(key, value) if route else 0, key, _copy(value)))
        elif isinstance(value, Mapping) and isinstance(old[name], Mapping) and value and old[name]:
            _plan(edits, layers, old[name], value, key, route)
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


def apply_edit(data: Any, edit: Edit) -> None:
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
        apply_edit(documents[edit.layer].data, edit)
    return {edit.layer for edit in edits}
