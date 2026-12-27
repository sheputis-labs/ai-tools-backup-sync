"""GitHub access through the `gh` program, always with one chosen account.

The active account of `gh` can change at any time. So each call and each git transfer uses
the token of the account that the user picked in `aisync init`.
"""

import base64
import json
import os
import re
import subprocess
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any

from .programs import required

HOST = "github.com"
Run = Callable[[list[str], Mapping[str, str]], tuple[int, str, str]]


class GitHubError(RuntimeError):
    pass


class NotFound(GitHubError):
    pass


@dataclass(frozen=True)
class Repo:
    id: int
    name: str  # owner and name
    visibility: str
    can_push: bool = False
    size: int = 0

    @property
    def private(self) -> bool:
        """An internal repository is not private, because the whole company can read it."""
        return self.visibility == "private"

    @property
    def url(self) -> str:
        return f"https://{HOST}/{self.name}.git"


def run_gh(args: list[str], env: Mapping[str, str]) -> tuple[int, str, str]:
    try:
        done = subprocess.run(
            [required("gh"), *args], env=dict(env), capture_output=True, text=True,
            encoding="utf-8", timeout=60, check=False, stdin=subprocess.DEVNULL,
        )  # fmt: skip
    except FileNotFoundError:
        raise GitHubError("the program gh is not installed") from None
    except subprocess.TimeoutExpired:
        raise GitHubError("GitHub did not answer") from None
    return done.returncode, done.stdout, done.stderr


def _environment() -> dict[str, str]:
    """Without the token variables, because they would replace the chosen account."""
    names = {"GH_TOKEN", "GITHUB_TOKEN", "GH_HOST", "GH_DEBUG", "DEBUG"}
    return {k: v for k, v in os.environ.items() if k not in names} | {"GH_PROMPT_DISABLED": "1"}


def accounts(run: Run | None = None) -> list[str]:
    """Signed-in accounts, with the active one first."""
    run = run or run_gh
    code, output, _ = run(["auth", "status", "--hostname", HOST, "--json", "hosts"], _environment())
    try:
        entries = json.loads(output)["hosts"].get(HOST, [])
        good = [e for e in entries if e.get("state", "success") == "success"]
        return [e["login"] for e in sorted(good, key=lambda e: not e.get("active"))]
    except (ValueError, KeyError, TypeError, AttributeError):
        text = "update the program gh" if code else "gh gave an answer that aisync cannot read"
        raise GitHubError(f"cannot list the GitHub accounts: {text}") from None


class GitHub:
    def __init__(self, account: str, run: Run | None = None):
        self.account = account
        self._run = run or run_gh
        self._token = ""

    def token(self) -> str:
        if not self._token:
            args = ["auth", "token", "--hostname", HOST, "--user", self.account]
            code, output, _ = self._run(args, _environment())
            if code or not output.strip():
                raise GitHubError(f"{self.account} is not signed in. Run: gh auth login")
            self._token = output.strip()
        return self._token

    def git_environment(self, url: str) -> dict[str, str]:
        """The token goes to git in the environment, and not in an argument or a file.

        The configuration of the user can hold a credential helper, or a rule that changes
        the address. Both can lead to another account, so they do not count here.
        """
        login = base64.b64encode(f"x-access-token:{self.token()}".encode()).decode()
        options = [
            (f"http.{url}.extraheader", ""),  # removes a header from the files of the user
            (f"http.{url}.extraheader", f"AUTHORIZATION: basic {login}"),
            ("credential.helper", ""),
            (f"url.{url}.insteadOf", url),  # the longest match wins
            (f"url.{url}.pushInsteadOf", url),
        ]
        result = {"GIT_CONFIG_COUNT": str(len(options))}
        for number, (name, value) in enumerate(options):
            result |= {f"GIT_CONFIG_KEY_{number}": name, f"GIT_CONFIG_VALUE_{number}": value}
        return result

    def api(self, path: str, body: Mapping[str, Any] | None = None) -> Any:
        args = ["api", "--hostname", HOST, path]
        for name, value in (body or {}).items():
            text = json.dumps(value) if isinstance(value, bool) else str(value)
            args += ["-F" if isinstance(value, bool) else "-f", f"{name}={text}"]
        if body is not None:
            args += ["--method", "POST"]
        code, output, error = self._run(args, _environment() | {"GH_TOKEN": self.token()})
        if code:
            if "HTTP 404" in error:
                raise NotFound(f"GitHub has no {path}, or {self.account} has no access")
            status = re.search(r"HTTP \d+", error)
            raise GitHubError(f"GitHub refused the request: {status[0] if status else 'no answer'}")
        try:
            return json.loads(output)
        except ValueError:
            raise GitHubError("GitHub gave an answer that aisync cannot read") from None

    def _repo(self, data: Any) -> Repo:
        try:
            visibility = data.get("visibility") or ("private" if data["private"] else "public")
            rights = data.get("permissions") or {}
            return Repo(
                int(data["id"]),
                data["full_name"],
                visibility,
                bool(rights.get("push")),
                int(data.get("size", 0)),
            )
        except (KeyError, TypeError, AttributeError, ValueError):
            raise GitHubError("GitHub gave an answer that aisync cannot read") from None

    def find(self, name: str) -> Repo | None:
        try:
            return self._repo(self.api(f"repos/{name}"))
        except NotFound:
            return None

    def by_id(self, number: int) -> Repo:
        return self._repo(self.api(f"repositories/{number}"))

    def create(self, name: str) -> Repo:
        owner, _, short = name.partition("/")
        path = "user/repos" if owner.lower() == self.account.lower() else f"orgs/{owner}/repos"
        body = {"name": short, "private": True, "has_wiki": False, "has_issues": False}
        repo = self._repo(self.api(path, body))
        if not repo.private:
            raise GitHubError(f"{repo.name} is not private. Delete it on GitHub")
        return repo

    def organizations(self) -> list[str]:
        try:
            return [o["login"] for o in self.api("user/orgs?per_page=100")]
        except GitHubError:
            return []  # the token has no right to list them, so the user types the name

    def organization_access(self, owner: str) -> str:
        """What the other members can do with a new private repository."""
        level = self.api(f"orgs/{owner}").get("default_repository_permission") or "unknown"
        members = len(self.api(f"orgs/{owner}/members?per_page=100"))
        count = "100 or more" if members >= 100 else str(members)
        return f"{owner} has {count} members. Their access to each repository: {level}"

    def readers(self, name: str) -> list[str]:
        """Other people who can read a repository."""
        people = self.api(f"repos/{name}/collaborators?per_page=100")
        return [p["login"] for p in people if p["login"].lower() != self.account.lower()]
