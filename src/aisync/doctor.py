"""Check the programs and the keychain that aisync needs. Nothing changes."""

import subprocess
from dataclasses import dataclass

from .programs import find
from .secretstore import system_keychain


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
    checks, programs = [], {}
    for name, purpose, argument in (
        ("git", "push and pull", "--version"),
        ("gh", "GitHub storage", "--version"),
        ("gitleaks", "the secret scan before a push", "version"),
    ):
        path = programs[name] = find(name)
        ok, detail = _run(path, argument) if path else (False, "not installed")
        checks.append(Check(name, ok, detail if ok else f"{detail}, needed for {purpose}"))
    if checks[1].ok and (gh := programs["gh"]):
        ok, _ = _run(gh, "auth", "status", "--active")
        checks.append(Check("gh sign-in", ok, "signed in" if ok else "run: gh auth login"))
    checks.append(_keychain())
    return checks


def _keychain() -> Check:
    backend = system_keychain()
    if backend is None:
        return Check("keychain", False, "none, secrets go to a private file", required=False)
    return Check("keychain", True, str(backend.name), required=False)
