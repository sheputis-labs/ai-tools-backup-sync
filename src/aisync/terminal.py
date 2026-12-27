"""Is there a user who reads the questions?"""

import os
import sys

AGENTS = ("CLAUDECODE", "AI_AGENT")  # an agent sets one of these for each command that it runs


class NoTerminal(RuntimeError):
    pass


def agent() -> bool:
    return any(os.environ.get(name) for name in AGENTS)


def attended() -> bool:
    """An agent can also give a terminal to a command. Then nobody else sees the questions."""
    if agent():
        return False
    return sys.stdin.isatty() and sys.stdout.isatty()


def require(reason: str) -> None:
    if not attended():
        raise NoTerminal(f"{reason}, so run it yourself in a terminal, and not through an agent")
