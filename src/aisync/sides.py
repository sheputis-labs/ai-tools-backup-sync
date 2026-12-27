"""Which repository holds an item: the portable one, or the private one of the user.

The private repository holds the account items that the user opted in, and the items that
belong to one machine. All other account items stay on the machine.
"""

from collections.abc import Iterable
from dataclasses import dataclass, field

from .machine import Machine
from .model import Item, SyncClass
from .policy import unit_of
from .remote import Remote
from .repository import Tree
from .state import Address, State, covers
from .store import Store

IN_PRIVATE = "is in the private repository"
FULL = "account/full"  # the layer of a full archive


def touches(first: Address, second: Address) -> bool:
    return covers(first, second) or covers(second, first)


@dataclass
class Side:
    """The rules for one repository on this machine."""

    private: bool
    store: Store
    machine_areas: list[Address] = field(default_factory=list)
    full: bool = False  # all account items, for a full archive

    @classmethod
    def of(cls, private: bool, machine: Machine, store: Store, tree: Tree) -> "Side":
        """`tree` is the content of the private repository."""
        areas: list[Address] = []
        if store.machine_id:
            remote = Remote(tree, machine, store, [machine_layer(store)])
            synced = [(c.item, c.key) for c in store.shared.choices if c.cls is SyncClass.SYNC]
            areas = [
                u for u in units(remote.state.leaves()) if not any(covers(s, u) for s in synced)
            ]
        return cls(private, store, areas)

    def mine(self, item: Item) -> bool:
        address = (item.file, item.key)
        elsewhere = item.private or any(touches(a, address) for a in self.machine_areas)
        if not self.private:
            return item.cls is SyncClass.SYNC and not elsewhere
        if item.key[:1] == ("hooks",):
            return False  # hooks have no fixed name
        if item.cls in (SyncClass.NEVER, SyncClass.REINSTALL) or item.locked:
            return False
        if self.full and item.cls is SyncClass.ACCOUNT:
            return True
        return elsewhere or item.cls is SyncClass.MACHINE

    def held(self) -> dict[Address, str]:
        """Areas of the other repository, also if they do not exist on this machine."""
        if self.private:
            return {}
        opted = [(c.item, c.key) for c in self.store.opted.choices]
        return dict.fromkeys([*opted, *self.machine_areas], IN_PRIVATE)

    def layers(self) -> list[str] | None:
        """None means the normal layers of the portable repository."""
        if not self.private:
            return None
        if self.full:
            return [FULL]
        return [*(f"account/{r}" for r in self.store.local.roles), machine_layer(self.store)]

    def place(self, address: Address) -> int:
        """The layer for a new item in the private repository."""
        layers = self.layers()
        if layers is None or self.full:
            return 0  # the base, or the one layer of a full archive
        for choice in self.store.opted.choices:
            if covers((choice.item, choice.key), address) and choice.role in self.store.local.roles:
                return layers.index(f"account/{choice.role}")
        return len(layers) - 1

    def orphans(self, state: State) -> list[Address]:
        """Units in the private repository that the user took back."""
        if not self.private or self.full:
            return []
        claimed = [
            *((c.item, c.key) for c in self.store.opted.choices),
            *self.machine_areas,
        ]
        return [u for u in units(state.leaves()) if not any(touches(c, u) for c in claimed)]


def machine_layer(store: Store) -> str:
    return f"layers/machine/{store.machine_id or 'unnamed'}"


def units(addresses: Iterable[Address]) -> list[Address]:
    return list(dict.fromkeys(unit_of(a) for a in addresses))
