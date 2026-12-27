"""Check the programs and the keychain that aisync needs. Nothing changes."""

import shutil
import subprocess
from dataclasses import dataclass

import keyring
from keyring.backends import fail, null


@dataclass(frozen=True)
class Check:
    name: str
    ok: bool
    detail: str
    required: bool = True


def _run(*command: str) -> tuple[bool, str]:
    try:
        result = subprocess.run(command, capture_output=True, text=True, timeout=15, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return False, "does not start"
    lines = (result.stdout or result.stderr).strip().splitlines()
    return result.returncode == 0, lines[0] if lines else ""


def run_checks() -> list[Check]:
    checks = []
    for name, purpose, argument in (
        ("git", "push and pull", "--version"),
        ("gh", "GitHub storage", "--version"),
        ("gitleaks", "the secret scan before a push", "version"),
    ):
        path = shutil.which(name)
        ok, detail = _run(path, argument) if path else (False, "not installed")
        checks.append(Check(name, ok, detail if ok else f"{detail}, needed for {purpose}"))
    if checks[1].ok:
        ok, _ = _run("gh", "auth", "status", "--active")
        checks.append(Check("gh sign-in", ok, "signed in" if ok else "run: gh auth login"))
    checks.append(_keychain())
    return checks


def _keychain() -> Check:
    try:
        backend = keyring.get_keyring()
    except Exception:  # keyring backends raise many types while they load
        backend = fail.Keyring()
    if isinstance(backend, fail.Keyring | null.Keyring):
        return Check("keychain", False, "none, secrets go to a private file", required=False)
    return Check("keychain", True, str(backend.name), required=False)
