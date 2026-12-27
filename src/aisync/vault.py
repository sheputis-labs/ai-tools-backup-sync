"""The vault: secret values in the age format, encrypted with the Master Password.

`age -d secrets.age` opens it without aisync. This module does no cryptography itself.
"""

import json
import secrets
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from importlib.resources import files
from pathlib import Path

import pyrage

from .private import write_private

FORMAT = 1
SHORTEST_PASSWORD = 16
WORDS = 6
TRIES = 3
PAUSE = 1.0


class VaultError(RuntimeError):
    pass


class WrongPassword(VaultError):
    def __init__(self):
        super().__init__("the Master Password does not open the vault")


@dataclass(frozen=True)
class Entry:
    value: str = field(repr=False)
    purpose: str = ""
    changed: str = ""


Vault = dict[str, Entry]


def now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


def generate_password() -> str:
    lines = files("aisync").joinpath("words.txt").read_text("utf-8").splitlines()
    words = [w for w in lines if w and not w.startswith("#")]
    return " ".join(secrets.choice(words) for _ in range(WORDS))


def password_problem(password: str) -> str:
    if len(password) < SHORTEST_PASSWORD:
        return f"the Master Password needs at least {SHORTEST_PASSWORD} characters"
    if len(set(password)) < 6:
        return "the Master Password repeats too few characters"
    return ""


def seal(vault: Vault, password: str) -> bytes:
    problem = password_problem(password)
    if problem:
        raise VaultError(problem)
    entries = {
        name: {"value": e.value, "purpose": e.purpose, "changed": e.changed}
        for name, e in sorted(vault.items())
    }
    text = json.dumps({"format": FORMAT, "secrets": entries}, ensure_ascii=False, indent=2)
    return pyrage.passphrase.encrypt(text.encode(), password)


def decrypt(content: bytes, password: str) -> bytes:
    """The library first measures the speed of the computer. If the work for this file would
    take too long, it stops. A busy computer can be fast enough a moment later."""
    for left in range(TRIES - 1, -1, -1):
        try:
            return pyrage.passphrase.decrypt(content, password)
        except pyrage.DecryptError as error:
            if not str(error).startswith("Excessive work"):
                raise WrongPassword from None
        if left:
            time.sleep(PAUSE)
    raise VaultError(
        "this computer is too slow or too busy to open the file. The password can be correct. "
        "Close other programs, and try again"
    )


def encrypt(content: bytes, password: str) -> bytes:
    """Encrypt, and make sure that the password opens the result."""
    problem = password_problem(password)
    if problem:
        raise VaultError(problem)
    result = pyrage.passphrase.encrypt(content, password)
    if decrypt(result, password) != content:
        raise VaultError("the encrypted content does not return in the same form")
    return result


def unseal(content: bytes, password: str) -> Vault:
    text = decrypt(content, password)
    try:
        data = json.loads(text)
        if data["format"] > FORMAT:
            raise VaultError("the vault needs a newer version of aisync")
        return {
            name: Entry(e["value"], e.get("purpose", ""), e.get("changed", ""))
            for name, e in data["secrets"].items()
        }
    except (ValueError, KeyError, TypeError, AttributeError):
        raise VaultError("the vault opened, but its content is not valid") from None


def save(file: Path, vault: Vault, password: str) -> None:
    """Write the vault only after a test that the password opens it again."""
    content = seal(vault, password)
    if unseal(content, password) != vault:
        raise VaultError("the new vault does not return the same values")
    write_private(file, content)


def open_with_tries(content: bytes, ask: Callable[[str], str]) -> tuple[Vault, str]:
    for left in range(TRIES - 1, -1, -1):
        password = ask("Master Password: ")
        try:
            return unseal(content, password), password
        except WrongPassword:
            if not left:
                raise
    raise WrongPassword  # pragma: no cover


def update(vault: Vault, values: Mapping[str, str], purposes: Mapping[str, str]) -> Vault:
    """Add or change values. An equal value keeps its date."""
    result = dict(vault)
    for name, value in values.items():
        old = vault.get(name)
        if old is None or old.value != value:
            purpose = purposes.get(name) or (old.purpose if old else "")
            result[name] = Entry(value, purpose, now())
    return result


def merge(first: Vault, second: Vault, choose: Callable[[str, Entry, Entry], Entry]) -> Vault:
    """Join two versions by name. `choose` decides between two different values."""
    result = dict(first)
    for name, entry in second.items():
        old = first.get(name)
        if old is not None and old.value != entry.value:
            entry = choose(name, old, entry)
        result[name] = entry
    return result
