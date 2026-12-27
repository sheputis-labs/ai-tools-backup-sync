"""`aisync init`: create or connect the configuration repositories."""

import re
import secrets
import shutil
from collections.abc import Callable
from functools import partial
from pathlib import Path

from .github import GitHub, GitHubError, Repo, Run, accounts
from .machine import Machine
from .repository import Repository
from .store import SYNCED, Connection, Store, StoreError, rules_kind

NAMES = {"portable": "ai-tools-config", "private": "ai-tools-config-private"}
# `ssh://git@host` holds a short name only, and that is fine. A password can have a slash.
_PASSWORD = re.compile(
    r"https?://[^/]*@|[a-z][\w+.-]*://[^/@]*:(?:[^/]*|(?!\d+(?:/|$)).*)@|(?:ssh://)?[\w-]{24,}@"
    r"|(?!file:)[a-z][\w+.-]*://.*[?#;]",
    re.I,
)
_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,99}")
_ID = re.compile(r"[a-z0-9][a-z0-9-]{0,30}")


GUEST = (
    "this machine is in guest mode. Nothing leaves it, and it keeps no connection to a "
    "repository. To end guest mode, run: aisync remove"
)


class InitStopped(RuntimeError):
    pass


def check_address(url: str) -> None:
    """git and aisync keep the address in plain files, and git can read it as an option."""
    if url.startswith("-") or "::" in url or url != url.strip() or _PASSWORD.match(url):
        raise InitStopped("this address is not valid. It must not hold a password or a token")


class Connector:
    def __init__(
        self,
        machine: Machine,
        store: Store,
        ask: Callable[[str], str] = input,
        say: Callable[[str], None] = print,
        run: Run | None = None,
        url_of: Callable[[Repo], str] = lambda repo: repo.url,
    ):
        self.machine, self.store, self.ask, self.say = machine, store, ask, say
        self.run, self.url_of = run, url_of

    def _agrees(self, question: str) -> bool:
        return self.ask(f"{question} [y/N] ").strip().lower() == "y"

    def _pick(self, title: str, options: list[str]) -> str:
        if len(options) == 1:
            self.say(f"{title}: {options[0]}")
            return options[0]
        self.say(f"{title}:")
        for number, option in enumerate(options, 1):
            self.say(f"  {number}  {option}")
        while True:
            answer = self.ask("  > ").strip()
            if answer.isdigit() and 1 <= int(answer) <= len(options):
                return options[int(answer) - 1]

    def name_machine(self) -> None:
        if self.store.machine_id:
            return
        default = f"{self.machine.os}-{secrets.token_hex(2)}"
        while not self.store.machine_id:
            self.say("The name of this machine goes to the private repository only.")
            name = self.ask(f"Name of this machine [{default}]: ").strip().lower() or default
            if _ID.fullmatch(name):
                self.store.machine_id = name
            else:
                self.say("  Use letters, digits, and hyphens.")

    def folder(self, kind: str) -> Path:
        return self.store.portable if kind == "portable" else self.store.private

    def _free(self, kind: str) -> None:
        if self.store.guest:
            raise InitStopped(GUEST)
        old = self.store.connections.get(kind)
        if old is None:
            return
        self.say(f"This machine is connected to {old.name or old.url}.")
        if not self._agrees("Connect to another repository instead?"):
            raise InitStopped("nothing changed")

    def init(self, kind: str = "portable", wanted: str = "") -> Connection:
        """`wanted` names a repository that must exist, for example "me/ai-tools-config"."""
        self._free(kind)
        self.name_machine()
        found = accounts(self.run)
        if not found:
            raise GitHubError("no account is signed in. Run: gh auth login")
        first = self.store.connections.get("portable")
        if kind == "private" and first and first.account in found:
            account = first.account
            self.say(f"GitHub account: {account}")
        else:
            account = self._pick("GitHub account", found)
        hub = GitHub(account, self.run)
        if wanted:
            repo = hub.find(wanted)
            if repo is None:
                raise InitStopped(f"{wanted} does not exist, or {account} cannot read it")
            return self._connect_to(kind, hub, account, self._existing(hub, repo))
        owner = self._pick("Owner of the repository", [account, *hub.organizations()])
        name = ""
        while not _NAME.fullmatch(name):
            name = self.ask(f"Name of the repository [{NAMES[kind]}]: ").strip() or NAMES[kind]
        repo = hub.find(f"{owner}/{name}")
        repo = self._existing(hub, repo) if repo else self._new(hub, account, owner, name)
        return self._connect_to(kind, hub, account, repo)

    def _connect_to(self, kind: str, hub: GitHub, account: str, repo: Repo) -> Connection:
        connection = Connection(self.url_of(repo), account, repo.id, repo.name)
        self._connect(kind, connection, hub)
        return connection

    def read_only(self, url: str) -> Connection:
        """For a deploy key or another credential that git already has."""
        check_address(url)
        self._free("portable")
        connection = Connection(url)
        self._connect("portable", connection, None)
        return connection

    def _existing(self, hub: GitHub, repo: Repo) -> Repo:
        if not repo.private:
            raise InitStopped(f"{repo.name} is {repo.visibility}. It must be private")
        if not repo.can_push:
            raise InitStopped(f"{hub.account} cannot write to {repo.name}")
        if any(c.id == repo.id for c in self.store.connections.values()):
            raise InitStopped("this repository is in use already. Pick another name")
        self.say(f"{repo.name} exists and is private.")
        others = hub.readers(repo.name)
        if others:
            self.say(f"  {len(others)} other people can read it: {', '.join(others[:10])}")
        if not self._agrees("Connect this machine to it?"):
            raise InitStopped("nothing changed")
        return repo

    def _new(self, hub: GitHub, account: str, owner: str, name: str) -> Repo:
        if owner != account:
            self.say(hub.organization_access(owner))
        if not self._agrees(f"Create the private repository {owner}/{name}?"):
            raise InitStopped("nothing changed")
        return hub.create(f"{owner}/{name}")

    @staticmethod
    def check_content(kind: str, tree: dict[str, bytes]) -> None:
        """Account items in the portable repository would reach the machines of clients."""
        if not tree:
            return
        if "aisync.toml" not in tree:
            raise InitStopped("this repository holds other files. Pick an empty repository")
        found = rules_kind(tree["aisync.toml"])
        if found != kind:
            raise InitStopped(f"this is a {found} repository, and you need a {kind} repository")

    def _connect(self, kind: str, connection: Connection, hub: GitHub | None) -> None:
        folder = self.folder(kind)
        fresh = folder.with_name(folder.name + ".new")
        remove_folder(fresh)
        try:
            repository = Repository(
                fresh, partial(hub.git_environment, connection.url) if hub else None
            )
            repository.connect(connection.url)
            repository.fetch()
            tree = repository.tree(repository.remote_head)
            self.check_content(kind, tree)
            # The rules and the vault of this machine stay. The next pull joins them.
            for name in ("aisync.toml", "vault/secrets.age"):
                if (folder / name).is_file():
                    (fresh / name).parent.mkdir(exist_ok=True)
                    shutil.copy2(folder / name, fresh / name)
            # The record of the last sync belongs to the old repository. With a new and empty
            # one, it would look like a deletion of everything.
            (self.store.folder / SYNCED[kind]).unlink(missing_ok=True)
            remove_folder(folder)
            fresh.rename(folder)
        finally:
            remove_folder(fresh)
        self.store.connections[kind] = connection
        self.store.save()


def remove_folder(folder: Path) -> None:
    """Git marks its files as read-only, and Windows does not delete such files."""

    def writable(function, path, _):
        Path(path).chmod(0o600)
        function(path)

    if folder.exists():
        shutil.rmtree(folder, onexc=writable)


def check_repository(
    connection: Connection | None, *, writing: bool, say=print, run: Run | None = None
) -> None:
    """Stop if the repository is not the one that the user connected, or is not private."""
    if connection is None or not connection.account:
        if writing:
            raise StoreError(
                "a push needs a GitHub account, to make sure that the repository is private. "
                "This machine can only pull. Run: aisync init"
            )
        return
    hub = GitHub(connection.account, run)
    try:
        repo = hub.by_id(connection.id)
        named = hub.find(connection.name)
    except GitHubError as error:
        raise StoreError(f"cannot check the repository on GitHub: {error}") from None
    if repo.name != connection.name or named is None or named.id != connection.id:
        raise StoreError(f"{connection.name} is not the same repository. Run: aisync init")
    if repo.private:
        return
    text = (
        f"{repo.name} is {repo.visibility}, so other people can read it. Make it private in the "
        "GitHub settings, and replace each secret and private value that it held"
    )
    if writing:
        raise StoreError(text)
    say(f"Warning: {text}.")
