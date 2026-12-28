"""Ask the user about each open finding and undecided item, and store the answers."""

from collections.abc import Callable, Collection
from typing import Any

from .analysis import Report, analyze
from .findings import SYSTEMS, Finding, Severity
from .inventory import collect
from .keycheck import tool_bindings
from .keys import propose
from .machine import Machine
from .markers import collect_markers, marker_pattern
from .model import Item, SyncClass
from .secrets import Scanner, check_secret_name
from .secretstore import SecretStore
from .store import Store, StoreError
from .variables import VariableError

CLASS_ANSWERS = {
    "y": ("sync it", SyncClass.SYNC),
    "m": (
        "use it on this machine only. A private repository gets a copy",
        SyncClass.MACHINE,
    ),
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
    secrets: SecretStore | None = None,
    scan: Scanner | None = None,
    **facts: Any,
) -> Report:
    """`facts` tells about the repositories, see `Engine.facts`."""
    secrets, other = secrets or SecretStore(store.folder), facts.get("other")

    def current() -> Report:
        known = secrets.all()
        report = analyze(machine, store, known=known, scan=scan, **facts)
        earlier = {new: old for old, new in report.earlier.items()}
        for secret in report.secrets:
            if secret.name in earlier:
                kind = "private" if secret.item.private else "portable"
                place = (secret.item.file, secret.key)
                secrets.wait(secret.name, kind, [place], earlier[secret.name])
                secrets.put(secret.name, secret.value, secret.purpose)
                say(f"Another place still has the earlier value of {earlier[secret.name]}. ")
                say(f"This machine stored that value as {secret.name}.")
            elif known.get(secret.name, secret.value) != secret.value:
                secrets.put(secret.name, secret.value, secret.purpose)
                say(f"{secret.name} has a new value. This machine stored it.")
        return report

    try:
        for item in current().undecided:
            _item(store, item, ask, say)
            store.save()
        for finding in current().findings:
            # An earlier answer can cover this finding too.
            if finding.severity is not Severity.INFO and not store.accepts(finding.decision):
                if finding.check == "secret":
                    _secret(store, secrets, finding, ask, say, other.names if other else ())
                else:
                    _finding(machine, store, finding, ask, say)
                store.save()
    except (Stop, EOFError):
        say("Stopped. The answers so far are stored.")
    return current()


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
    options["m"] = "use the item on this machine only. A private repository gets a copy"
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
        _variable(machine, store, finding, ask, say)


def _secret(
    store: Store, secrets: SecretStore, finding: Finding, ask, say, in_use: Collection[str]
) -> None:
    """`in_use` holds the names in the repositories. Until the next push, another machine can
    take a name that is not there."""
    if finding.evidence in secrets.all().values():
        return  # an earlier answer covers the same value
    say(f"\n{finding.severity}: {finding.place}\n  {finding.message}")
    options = {
        "k": "keep the value on this machine and sync a placeholder",
        "a": "it is not a secret",
        "c": "keep the item local, it belongs to an account or a client",
    }
    if finding.proposal == "quotes":
        del options["k"]
    answer = _choose(options, ask, say)
    if answer == "a":
        store.accept(finding.decision, shared=False)
    elif answer == "c":
        store.choose(finding.item, SyncClass.ACCOUNT)
    elif answer == "k":
        _keep_secret(secrets, finding, ask, say, in_use)


def _keep_secret(secrets: SecretStore, finding: Finding, ask, say, in_use: Collection[str]) -> None:
    name = finding.secret_name  # for a changed value, this is the name that it had before
    while not name:
        name = ask("  Name of the secret, for example MY_API_KEY: ").strip().upper()
        if not check_secret_name(name) or secrets.get(name) is not None:
            say("  Use a new name with letters, digits, and underscores.")
            name = ""
    # A name that the repository has is the choice of the user for this value.
    if secrets.get(name) is None and name not in in_use:
        kind = "private" if finding.item.private else "portable"
        secrets.wait(name, kind, [(finding.item.file, finding.item.key)])
    if not secrets.put(name, finding.evidence, finding.place):
        say("  No keychain is available. The value is in a private file on this machine.")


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


def _variable(machine: Machine, store: Store, finding: Finding, ask, say) -> None:
    folder = ask("  Folder that the variable stands for: ").strip().rstrip("/\\")
    if not folder or not finding.evidence.startswith(folder):
        say("  The path does not start with this folder. Nothing changed.")
        return
    name = ask("  Name of the variable: ").strip()
    pattern = marker_pattern(collect_markers(machine, store.markers))
    if pattern and pattern.search(name.replace("_", " ")):
        say("  The name goes to the repository, and it holds one of your markers.")
        return
    try:
        store.set_variable(name, folder)
    except (StoreError, VariableError) as error:
        say(f"  {error}")
