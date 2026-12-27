"""Secret values on this machine: the system keychain, or a private file without one."""

import json
from contextlib import suppress
from pathlib import Path

import keyring
from keyring.backend import KeyringBackend
from keyring.backends import fail, null
from keyring.errors import KeyringError

from .private import write_private

SERVICE = "aisync"


class SecretStoreError(RuntimeError):
    pass


def system_keychain() -> KeyringBackend | None:
    try:
        backend = keyring.get_keyring()
    except Exception:  # keyring backends raise many types while they load
        return None
    return None if isinstance(backend, fail.Keyring | null.Keyring) else backend


class SecretStore:
    """A keychain cannot list its entries, so `names.json` holds the names and purposes."""

    def __init__(self, folder: Path, keychain: KeyringBackend | None = None):
        self.keychain = keychain
        self._index = folder / "secret-names.json"
        self._file = folder / "secret-values.json"
        self._service = f"{SERVICE}:{folder}"
        self.load()

    def load(self) -> None:
        self.purposes: dict[str, str] = self._read(self._index)

    @staticmethod
    def _read(file: Path) -> dict[str, str]:
        try:
            data = json.loads(file.read_text("utf-8"))
        except FileNotFoundError:
            return {}
        except (ValueError, OSError):
            raise SecretStoreError(f"cannot read {file.name}") from None
        if not isinstance(data, dict):
            raise SecretStoreError(f"cannot read {file.name}")
        return data

    @staticmethod
    def _save(file: Path, data: dict[str, str]) -> None:
        text = json.dumps(data, ensure_ascii=False, indent=2, sort_keys=True)
        write_private(file, text.encode())

    @property
    def in_file(self) -> list[str]:
        """Names with a value in the private file and not in the keychain."""
        return sorted(self._read(self._file))

    def get(self, name: str) -> str | None:
        in_file = self._read(self._file)
        if name in in_file:
            return in_file[name]
        if self.keychain is None or name not in self.purposes:
            return None
        try:
            return self.keychain.get_password(self._service, name)
        except KeyringError:
            raise SecretStoreError("the keychain did not give access") from None

    def put(self, name: str, value: str, purpose: str = "") -> bool:
        """Returns False if the value is in the private file."""
        stored = self._to_keychain(name, value)
        in_file = self._read(self._file)
        if not stored:
            self._save(self._file, {**in_file, name: value})
        elif name in in_file:
            del in_file[name]
            self._save(self._file, in_file)
        if self.purposes.get(name) != (purpose or self.purposes.get(name, "")) or (
            name not in self.purposes
        ):
            self.purposes[name] = purpose or self.purposes.get(name, "")
            self._save(self._index, self.purposes)
        return stored

    def _to_keychain(self, name: str, value: str) -> bool:
        if self.keychain is None:
            return False
        try:
            self.keychain.set_password(self._service, name, value)
            # Some keychains limit the length of a value.
            return self.keychain.get_password(self._service, name) == value
        except Exception:  # Windows raises its own error types for a long value
            return False

    def delete(self, name: str) -> None:
        in_file = self._read(self._file)
        if in_file.pop(name, None) is not None:
            self._save(self._file, in_file)
        if self.keychain is not None and name in self.purposes:
            with suppress(KeyringError):
                self.keychain.delete_password(self._service, name)
        if self.purposes.pop(name, None) is not None:
            self._save(self._index, self.purposes)

    def forget_all(self) -> list[str]:
        """Delete each value. Returns the names that the keychain did not delete."""
        failed, in_file = [], self.in_file
        for name in list(self.purposes):
            self.delete(name)
            if self.keychain is None:
                if name not in in_file:
                    failed.append(name)  # an earlier session put it in a keychain
                continue
            try:
                left = self.keychain.get_password(self._service, name)
            except KeyringError:
                left = True
            if left:
                failed.append(name)
        if failed:
            self.purposes = dict.fromkeys(failed, "")
            self._save(self._index, self.purposes)
        return failed

    def all(self) -> dict[str, str]:
        values = {name: self.get(name) for name in self.purposes}
        return {name: value for name, value in values.items() if value is not None}
