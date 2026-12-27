"""The `aisync secrets` commands. Each value comes from a hidden prompt in a terminal."""

import getpass
import json
import warnings
from collections.abc import Callable
from contextlib import suppress
from pathlib import Path

from . import terminal
from . import vault as vaults
from .content import pieces
from .inventory import collect
from .machine import Machine
from .model import SyncClass
from .private import write_private
from .secrets import needed
from .secretstore import SecretStore
from .store import Store
from .terminal import NoTerminal
from .vault import Entry, Vault, VaultError

Ask = Callable[[str], str]
NEW_VAULT = "new-vault"  # this machine replaces the vault of the repository at the next push
WANTED = "wanted-secrets.json"  # names and places, never values


def hidden(prompt: str) -> str:
    """Read a secret from the terminal. There is no other way to give one to aisync."""
    require_terminal()
    with warnings.catch_warnings():
        warnings.simplefilter("error", getpass.GetPassWarning)
        try:
            return getpass.getpass(prompt)
        except getpass.GetPassWarning:
            raise NoTerminal("the terminal cannot hide the input") from None


def require_terminal() -> None:
    terminal.require("this command handles secrets")


def vault_file(store: Store) -> Path:
    return store.private / "vault" / "secrets.age"


def needed_names(store: Store) -> dict[str, list[str]]:
    """Secrets that the stored configuration needs, with the files that need them."""
    result: dict[str, list[str]] = {}
    with suppress(OSError, ValueError):  # an archive has no copy on this machine
        result = json.loads((store.folder / WANTED).read_text("utf-8"))
    for folder in (store.portable, store.private):
        for file in sorted(folder.rglob("*")) if folder.is_dir() else []:
            place = file.relative_to(folder)
            if place.parts[0] in (".git", "vault") or not file.is_file():
                continue
            for name in needed(file.read_text("utf-8", errors="ignore")):
                result.setdefault(name, []).append(place.as_posix())
    return result


def remember_missing(store: Store, secrets: SecretStore, need: dict[str, list[str]]) -> None:
    """Keep the names that a pull or a restore did not get, for `aisync secrets fill`."""
    file, known = store.folder / WANTED, {}
    with suppress(OSError, ValueError):
        known = json.loads(file.read_text("utf-8"))
    wanted = {n: p for n, p in (known | need).items() if secrets.get(n) is None}
    if wanted:
        write_private(file, json.dumps(wanted, indent=1).encode())
    else:
        file.unlink(missing_ok=True)


def show(store: Store, secrets: SecretStore, say=print) -> int:
    need = needed_names(store)
    in_file = set(secrets.in_file)
    for name in sorted({*secrets.purposes, *need}):
        if secrets.get(name) is None:
            place = "MISSING"
        else:
            place = "private file" if name in in_file else "keychain"
        purpose = secrets.purposes.get(name) or ", ".join(need.get(name, []))
        say(f"{name}  [{place}]  {purpose}")
    state = "exists" if vault_file(store).is_file() else "does not exist"
    say(f"The vault {state}.")
    return 0


def holders(machine: Machine, store: Store, value: str) -> list[str]:
    """The items that a push sends and that hold this value. Items of one machine go to the
    private repository."""
    items = [i for group in collect(machine).values() for i in store.apply(group or [])]
    sent = (i for i in items if i.cls in (SyncClass.SYNC, SyncClass.MACHINE) and not i.error)
    return [i.place for i in sent if any(value in p.text for p in pieces(machine, i))]


def forget(
    secrets: SecretStore,
    name: str,
    ask: Callable[[str], str] = input,
    say=print,
    places: Callable[[str], list[str]] = lambda value: [],
) -> int:
    """Remove a value that is no secret, or that this machine does not need."""
    if name not in secrets.purposes and name not in secrets.in_file:
        say("There is no secret with this name. For the names, run: aisync secrets list")
        return 1
    value = secrets.get(name)
    if value is None:
        say("The keychain does not give the value, so aisync cannot search for it in your files.")
    elif found := places(value):
        say("These items hold the value. Without the stored value, the next push can send it as")
        say("plain text:")
        for place in found:
            say(f"  {place}")
        say("If the value is a secret, answer n, and remove it from these items first.")
    if ask(f"Remove the stored value of {name} from this machine? [y/N] ").strip().lower() != "y":
        return 1
    secrets.delete(name)
    say("The value is gone. Your configuration keeps it. For a value that is no secret, accept")
    say("it with: aisync resolve")
    return 0


def fill(
    store: Store,
    secrets: SecretStore,
    ask: Ask = hidden,
    say=print,
    need: dict[str, list[str]] | None = None,
    vault_content: bytes = b"",
) -> list[str]:
    """Get each missing value: from the vault first, then from the user.

    Returns the names that are still missing.
    """
    need = needed_names(store) if need is None else need
    missing = [n for n in sorted(need) if secrets.get(n) is None]
    if not missing:
        say("No secret is missing.")
        return []
    file = vault_file(store)
    content = vault_content or (file.read_bytes() if file.is_file() else b"")
    if content:
        say(f"{len(missing)} secrets are missing, and a vault exists.")
        try:
            vault, _ = vaults.open_with_tries(content, ask)
        except VaultError as error:
            say(f"{error}. Enter each value instead.")
        else:
            for name in [n for n in missing if n in vault]:
                _put(secrets, name, vault[name].value, vault[name].purpose, say)
                missing.remove(name)
    for name in list(missing):
        purpose = secrets.purposes.get(name, "")
        say(f"\n{name}" + (f": {purpose}" if purpose else ""))
        say("  Needed by: " + ", ".join(need[name]))
        value = ask("  Value (empty to skip): ")
        if value:
            _put(secrets, name, value, purpose, say)
            missing.remove(name)
    remember_missing(store, secrets, need)
    if missing:
        say(f"\nStill missing: {', '.join(missing)}")
        say("The items that need them stay as they are. To continue: aisync secrets fill")
    return missing


def _put(secrets: SecretStore, name: str, value: str, purpose: str, say) -> None:
    if not secrets.put(name, value, purpose):
        say(f"  No keychain is available. {name} is in a private file on this machine.")


def backup(
    store: Store,
    values: dict[str, str],
    purposes: dict[str, str],
    ask: Ask = hidden,
    confirm: Ask = input,
    say=print,
    *,
    fresh: bool = False,
) -> bool:
    """`fresh` replaces a vault whose password is lost."""
    if not values:
        say("No secret was found, so there is nothing to back up.")
        return False
    file = vault_file(store)
    vault: Vault = {}
    if fresh and file.is_file():
        say("The new vault replaces the old one. It holds only the values of this machine.")
        say("A value that is only in the old vault is then lost.")
    if file.is_file() and not fresh:
        vault, password = vaults.open_with_tries(file.read_bytes(), ask)
    else:
        say(f"This creates an encrypted vault with {len(values)} secrets:")
        for name in sorted(values):
            say(f"  {name}  {purposes.get(name, '')}")
        say(
            "Nobody can recover a forgotten Master Password. The vault is then lost, but the "
            "values on this machine stay."
        )
        if confirm("Create the vault? [y/N] ").strip().lower() != "y":
            return False
        password = new_password(ask, confirm, say)
    new = vaults.update(vault, values, purposes)
    if new == vault:
        say("The vault is current.")
        return True
    vaults.save(file, new, password)
    if fresh and "private" in store.connections:
        write_private(store.folder / NEW_VAULT, b"")
    say(f"The vault holds {len(new)} secrets: {file}")
    if "private" not in store.connections:
        say("It is only on this machine. For a backup, run: aisync init --private")
    else:
        say("To send it to the private repository, run: aisync push")
    return True


def new_password(ask: Ask = hidden, confirm: Ask = input, say=print) -> str:
    while True:
        if confirm("Generate a passphrase of 6 words? [Y/n] ").strip().lower() != "n":
            password = vaults.generate_password()
            say(f"\n  {password}\n\nWrite it down or put it in your password manager.")
            while ask("Enter it to confirm: ") != password:
                say("This is not the same.")
            return password
        password = ask("New Master Password: ")
        problem = vaults.password_problem(password)
        if problem:
            say(f"{problem[0].upper()}{problem[1:]}.")
        elif ask("Enter it again: ") == password:
            return password
        else:
            say("The two entries are different.")


def change_password(store: Store, ask: Ask = hidden, confirm: Ask = input, say=print) -> None:
    file = vault_file(store)
    if not file.is_file():
        raise VaultError("there is no vault")
    vault, _ = vaults.open_with_tries(file.read_bytes(), ask)
    vaults.save(file, vault, new_password(ask, confirm, say))
    say(
        "The vault has the new password. Old copies in the git history still open with the old "
        "password. If somebody knows it, replace the secrets themselves."
    )


def choose_entry(confirm: Ask = input, say=print) -> Callable[[str, Entry, Entry], Entry]:
    """Ask which of two vault values to keep, without showing them."""

    def choose(name: str, local: Entry, remote: Entry) -> Entry:
        say(f"{name} has two different values.")
        say(f"  l  this machine, changed {local.changed or 'at an unknown time'}")
        say(f"  r  the repository, changed {remote.changed or 'at an unknown time'}")
        while True:
            answer = confirm("  > ").strip().lower()
            if answer in ("l", "r"):
                return local if answer == "l" else remote

    return choose
