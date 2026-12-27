"""Ask the user about each open finding and undecided item, and store the answers."""

from collections.abc import Callable

from .analysis import Report, analyze
from .findings import SYSTEMS, Finding, Severity
from .inventory import collect
from .keycheck import tool_bindings
from .keys import propose
from .machine import Machine
from .model import Item, SyncClass
from .store import Store, StoreError
from .variables import VariableError

CLASS_ANSWERS = {
    "y": ("sync it", SyncClass.SYNC),
    "m": ("keep it on this machine", SyncClass.MACHINE),
    "a": ("keep it local, it belongs to an account or a client", SyncClass.ACCOUNT),
    "n": ("never sync it", SyncClass.NEVER),
}


class Stop(Exception):
    """The user ends the questions. The answers so far are stored."""


def resolve(
    machine: Machine,
    store: Store,
    ask: Callable[[str], str] = input,
    say: Callable[[str], None] = print,
) -> Report:
    try:
        for item in analyze(machine, store).undecided:
            _item(store, item, ask, say)
            store.save()
        for finding in analyze(machine, store).findings:
            # An earlier answer can cover this finding too.
            if finding.severity is not Severity.INFO and not store.accepts(finding.decision):
                _finding(machine, store, finding, ask, say)
                store.save()
    except (Stop, EOFError):
        say("Stopped. The answers so far are stored.")
    return analyze(machine, store)


def _choose(options: dict[str, str], ask, say) -> str:
    options = {**options, "s": "skip it for now", "q": "stop"}
    for letter, text in options.items():
        say(f"    {letter}  {text}")
    while True:
        answer = ask("  > ").strip().lower()
        if answer == "q":
            raise Stop
        if answer in options:
            return answer
        say("  Enter one of: " + ", ".join(options))


def _item(store: Store, item: Item, ask, say) -> None:
    say(f"\n{item.place}" + (f"  ({item.note})" if item.note else ""))
    answer = _choose({k: text for k, (text, _) in CLASS_ANSWERS.items()}, ask, say)
    if answer != "s":
        store.choose(item, CLASS_ANSWERS[answer][1])


def _finding(machine: Machine, store: Store, finding: Finding, ask, say) -> None:
    say(f"\n{finding.severity}: {finding.place}\n  {finding.message}")
    if finding.targets:
        say("  Systems: " + ", ".join(finding.targets))
    if finding.check in ("syntax", "round-trip"):
        say("  Repair the file. No rule can accept this.")
        return
    options = {"a": "accept it as it is"}
    others = tuple(s for s in SYSTEMS if s not in finding.targets)
    if finding.targets and others:
        options["o"] = "sync the item only to: " + ", ".join(others)
    if finding.check == "path" and not finding.item.link_target:
        options["v"] = "use a path variable"
    if finding.proposal == "key map":
        options.pop("o", None)
        options["p"] = "use a key map"
    options["m"] = "keep the item on this machine"
    options["c"] = "keep the item local, it belongs to an account or a client"
    answer = _choose(options, ask, say)
    if answer == "a":
        store.accept(finding.decision, shared=not finding.private)
    elif answer == "o":
        limit = tuple(s for s in finding.item.systems or SYSTEMS if s in others)
        store.choose(finding.item, SyncClass.SYNC, finding.item.role, limit)
    elif answer == "p":
        _keymap(machine, store, finding, ask, say)
    elif answer in ("m", "c"):
        cls = SyncClass.MACHINE if answer == "m" else SyncClass.ACCOUNT
        store.choose(finding.item, cls)
    elif answer == "v":
        _variable(store, finding, ask, say)


def _keymap(machine: Machine, store: Store, finding: Finding, ask, say) -> None:
    items = [i for group in collect(machine).values() for i in store.apply(group or [])]
    _, bindings = tool_bindings(machine, items)[finding.item.tool]
    target = finding.targets[0]
    keymap = propose(bindings, target)
    say(f"  Proposed keys for {finding.item.tool} on {target}:")
    for old, new in keymap.keys.items():
        say(f"    {old}  ->  {new or 'left out, no free key'}")
    if ask("  Use this map? [y/N] ").strip().lower() == "y":
        store.confirm(keymap)


def _variable(store: Store, finding: Finding, ask, say) -> None:
    folder = ask("  Folder that the variable stands for: ").strip().rstrip("/\\")
    if not folder or not finding.evidence.startswith(folder):
        say("  The path does not start with this folder. Nothing changed.")
        return
    name = ask("  Name of the variable: ").strip()
    try:
        store.set_variable(name, folder)
    except (StoreError, VariableError) as error:
        say(f"  {error}")
