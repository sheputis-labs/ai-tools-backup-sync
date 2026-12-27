"""`aisync setup`: the portable items on a new machine, from a repository or an archive."""

import re
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from pathlib import Path

from .archive import Archive
from .connect import PASSWORD, Connector, InitStopped, remove_folder
from .inventory import TOOLS, collect
from .repository import Repository
from .sync import Engine, Result

_NAME = re.compile(r"[\w.-]+/[\w.-]+")
_GITHUB = re.compile(
    r"(?:https://github\.com/|(?:ssh://)?git@github\.com[:/])([\w.-]+/[\w.-]+?)(?:\.git)?/?", re.I
)


@dataclass(frozen=True)
class Source:
    file: Path | None = None
    name: str = ""  # owner/name on GitHub
    url: str = ""

    @classmethod
    def read(cls, text: str) -> "Source":
        file = Path(text).expanduser()
        if file.is_file():
            return cls(file=file)
        github = _GITHUB.fullmatch(text)
        if github:
            return cls(name=github[1], url=text)
        if _NAME.fullmatch(text) and not text.endswith((".zip", ".age")):
            return cls(name=text, url=f"https://github.com/{text}.git")
        if text.startswith("-") or "::" in text or PASSWORD.match(text):
            raise InitStopped("this address is not valid. It must not hold a password")
        if "://" in text or re.match(r"[\w.-]+@[\w.-]+:", text):
            return cls(url=text)
        raise InitStopped(f"there is no archive at {text}")


@dataclass
class Setup:
    engine: Engine
    connector: Callable[[], Connector]
    fresh_engine: Callable[[], Engine]  # reads the store again after a new connection
    before_apply: Callable[[], None] = lambda: None
    steps: list[str] = field(default_factory=list)

    def run(
        self,
        source: Source,
        *,
        guest: bool = False,
        yes: bool = False,
        dry_run: bool = False,
        only: Sequence[str] = (),
    ) -> Result:
        """A dry run on a new machine leaves no state behind."""
        folder = self.engine.store.folder
        new = dry_run and not folder.exists()
        try:
            return self._run(source, guest=guest, yes=yes, dry_run=dry_run, only=only)
        finally:
            if new:
                remove_folder(folder)

    def _run(
        self, source: Source, *, guest: bool, yes: bool, dry_run: bool, only: Sequence[str]
    ) -> Result:
        store, say = self.engine.store, self.engine.say
        self.engine.guided = True
        options = {"yes": yes, "dry_run": dry_run, "only": only}
        connected = store.connections.get("portable")
        if connected:
            same = source.name == connected.name if source.name else source.url == connected.url
            if not guest and source.file is None and same:
                return self._end(self.engine, self.engine.pull(**options), dry_run)
            raise InitStopped(
                "this machine is connected to a repository already. Use aisync pull or aisync "
                "restore. To start again, run: aisync remove --keep-files"
            )
        if store.connections:
            raise InitStopped(
                "this machine is connected to a private repository. To start again, run: "
                "aisync remove --keep-files"
            )
        if store.guest and not guest:
            say("This machine stays in guest mode. To end guest mode, run: aisync remove")
        store.guest = store.guest or guest
        if store.guest:
            store.local.roles = []  # a role can name a client
        self._describe()
        if source.file is None and not store.guest:
            if dry_run:
                raise InitStopped("a dry run needs an archive, or a guest machine")
            self._connect(source)
            engine = self.fresh_engine()
            engine.guided = True
            return self._end(engine, engine.pull(yes=yes, only=only), dry_run)
        archive = self._archive(source)
        if not dry_run:
            store.save()  # guest mode is on before the first file arrives
        result = self.engine.install(archive, setup=True, **options)
        return self._end(self.engine, result, dry_run)

    def _connect(self, source: Source) -> None:
        with self.engine.lock():
            connector = self.connector()
            if source.name:
                connector.init(wanted=source.name)
            else:
                connector.read_only(source.url)

    def _archive(self, source: Source) -> Archive:
        if source.file:
            try:
                content = source.file.read_bytes()
            except OSError as error:
                raise InitStopped(f"cannot read {source.file}: {error.strerror}") from None
            return self.engine.open_archive(content)
        # A clone holds the address and the history, so it does not stay on a guest machine.
        folder = self.engine.store.folder / "incoming"
        remove_folder(folder)
        try:
            repository = Repository(folder)
            repository.connect(source.url)
            repository.fetch()
            tree = repository.tree(repository.remote_head)
        finally:
            remove_folder(folder)
        if not tree:
            raise InitStopped("this repository is empty")
        Connector.check_content("portable", tree)
        return Archive("", portable=tree)

    def _describe(self) -> None:
        engine = self.engine
        machine, say = engine.machine, engine.say
        found = [TOOLS[name][0] for name, items in collect(machine).items() if items is not None]
        say(f"This machine: {machine.os}, with {', '.join(found) or 'no known tool'}.")
        policy = machine.managed()
        if policy:
            places = ", ".join(policy.names) or "managed-mcp.json"
            say(f"A company manages Claude Code here: {places}. Its settings win.")
        for name in policy.unreadable:
            say(f"  aisync cannot read {name}, so it cannot report each clash.")
        if engine.store.guest:
            say(
                "Guest mode: items come to this machine, and nothing leaves it. Make sure that "
                "the company allows your own configuration here."
            )

    def _end(self, engine: Engine, result: Result, dry_run: bool) -> Result:
        if dry_run:
            return result
        steps, which = self.steps, engine.machine.which
        self.before_apply()
        if which("claude") is None:
            steps.append("Install Claude Code: https://code.claude.com")
        claude = collect(engine.machine)["claude"] or []
        if not any(i.key[:1] == ("oauthAccount",) for i in claude):
            steps.append("Start Claude Code. If it asks, sign in with the account for this machine")
        if step := engine.integration():
            steps.append(step)
        if engine.programs:
            steps.append(f"Install these programs: {', '.join(sorted(engine.programs))}")
        if any(k[:1] == ("enabledPlugins",) for _, k in result.written):
            steps.append("Run aisync check. It names the plugin options that need a value")
        if result.left:
            steps.append("Decide about the items above that stayed as they are")
        if engine.store.guest:
            steps.append("At the end of your work here, run: aisync remove")
        elif not engine.store.connections:
            steps.append("To send changes from this machine, connect a repository: aisync init")
        engine.say("\nNext steps:")
        for number, step in enumerate(steps, 1):
            engine.say(f"  {number}. {step}")
        return result


def groups(values: Sequence[str], known: Sequence[str]) -> list[str]:
    """`--only skills,styling` names two groups. An item name can hold a comma."""
    result = []
    for value in values:
        parts = [p.strip() for p in value.split(",")]
        result += parts if all(p in known for p in parts) else [value]
    return result
