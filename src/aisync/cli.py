"""The aisync command."""

import argparse
import json
import sys
from collections.abc import Callable, Iterator, Mapping
from contextlib import suppress
from dataclasses import replace
from functools import partial
from pathlib import Path

from . import __version__, notice, secretcli, terminal
from .analysis import Report, analyze
from .archive import ArchiveError
from .claude import marketplaces
from .connect import GUEST, Connector, InitStopped
from .doctor import run_checks
from .documents import DocumentError
from .findings import SYSTEMS, Severity
from .github import GitHubError
from .inventory import TOOLS, collect
from .layers import LayerError
from .machine import Machine
from .markers import OWN_WORDS, SHORTEST
from .model import Item, SyncClass, counted
from .policy import GROUPS
from .private import write_private
from .removal import Removal
from .repository import Repository, RepositoryError
from .resolve import resolve
from .secretstore import SecretStore, SecretStoreError, system_keychain
from .setup import Setup, Source, groups
from .snapshots import SnapshotError
from .state import StateError
from .store import Store, StoreError, state_folder
from .sync import HELD, Engine, SyncError, clean
from .terminal import NoTerminal
from .variables import VariableError
from .vault import VaultError
from .visibility import PublicList, address

ERRORS = (
    DocumentError,
    StoreError,
    VariableError,
    SecretStoreError,
    VaultError,
    NoTerminal,
    SyncError,
    RepositoryError,
    StateError,
    SnapshotError,
    LayerError,
    GitHubError,
    InitStopped,
    ArchiveError,
)


# A new command is off in guest mode until somebody adds it here.
GUEST_COMMANDS = {
    *("setup", "remove", "undo", "inventory", "check", "status", "secrets", "doctor"),
}  # an archive comes with `setup`, so `restore` is not here


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")
    args = _parser().parse_args(argv)
    try:
        if not args.for_guests and Store.open(_machine()).guest:
            raise InitStopped(GUEST)
        return args.run(args)
    except ERRORS as error:
        print(f"aisync: {error}", file=sys.stderr)
        return 2


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="aisync", description=__doc__)
    parser.add_argument("--version", action="version", version=f"aisync {__version__}")
    commands = parser.add_subparsers(required=True, metavar="command")

    def add(name: str, run, text: str) -> argparse.ArgumentParser:
        command = commands.add_parser(name, help=text)
        command.set_defaults(run=run, for_guests=name in GUEST_COMMANDS)
        return command

    only = f"an item, or groups with commas: {', '.join(GROUPS)}"
    inventory = add("inventory", show_inventory, "list the configuration items")
    inventory.add_argument("--all", action="store_true", help="include items that never sync")
    check = add("check", show_check, "find content that breaks on another machine")
    check.add_argument("--target", choices=(*SYSTEMS, "wsl"), help="check one operating system")
    for command in (inventory, check):
        command.add_argument("--json", action="store_true", help="print JSON")
    status = add("status", show_status, "show local, remote, and conflicting changes")
    status.add_argument("--json", action="store_true", help="print JSON")
    hook = add("notice", run_notice, "print the line that the plugin shows at a session start")
    hook.add_argument("--fetch", action="store_true", help="get the state of the repository")
    diff = add("diff", show_diff, "show the changes in portable form")
    diff.add_argument("item", nargs="?", default="")
    for name, text in (
        ("pull", "bring changes from the repository to this machine"),
        ("push", "send changes from this machine to the repository"),
    ):
        command = add(name, run_sync, text)
        command.set_defaults(action=name)
        command.add_argument("--dry-run", action="store_true", help="stop after the plan")
        command.add_argument("--yes", action="store_true", help="accept the plan, but not code")
        if name == "pull":
            command.add_argument("--only", action="append", default=[], metavar="ITEM", help=only)
    setup = add("setup", run_setup, "set up this machine from a repository or an archive")
    setup.add_argument("source", help="an archive file, OWNER/NAME on GitHub, or a git address")
    setup.add_argument("--guest", action="store_true", help="nothing can leave this machine")
    setup.add_argument("--only", action="append", default=[], metavar="ITEM", help=only)
    setup.add_argument("--dry-run", action="store_true", help="stop after the plan")
    setup.add_argument("--yes", action="store_true", help="accept the plan, but not code")
    remove = add("remove", run_remove, "remove everything that aisync added to this machine")
    remove.add_argument("--keep-files", action="store_true", help="keep the items, end the sync")
    remove.add_argument("--yes", action="store_true", help="accept the plan")
    init = add("init", run_init, "create or connect the configuration repository")
    init.add_argument("--private", action="store_true", help="the second one, for account items")
    init.add_argument("--read-only", metavar="URL", help="connect without a GitHub account")
    opt_in = add("opt-in", run_opt_in, "send one account item to the private repository")
    opt_in.add_argument("item", help='for example "claude/agent-memory/NAME"')
    opt_in.add_argument("--role", default="", help="only machines with this role get the item")
    role = add("role", run_role, "show the roles of this machine, or add one")
    role.add_argument("name", nargs="?", default="")
    export = add("export", run_export, "write the configuration to an archive file")
    export.add_argument("file")
    export.add_argument("--full", action="store_true", help="add account items, and encrypt")
    export.add_argument("--with-secrets", action="store_true", help="add an encrypted vault")
    restore = add("restore", run_restore, "bring items from an archive file to this machine")
    restore.add_argument("file")
    restore.add_argument("--only", action="append", default=[], metavar="ITEM", help=only)
    restore.add_argument("--dry-run", action="store_true", help="stop after the plan")
    restore.add_argument("--yes", action="store_true", help="accept the plan, but not code")
    add("undo", lambda args: 1 if _engine().undo() else 0, "bring back the files of the last pull")
    add("resolve", run_resolve, "decide each open finding and undecided item")
    classify = add("classify", run_classify, "set the class of one item")
    classify.add_argument("item", help='for example "claude/settings.json > env > NAME"')
    classify.add_argument("cls", metavar="class", choices=[c.value for c in SyncClass])
    add("marker", run_marker, "add a term that must not leave this machine")
    secrets = add("secrets", run_secrets, "manage secret values and the vault")
    actions = ("list", "fill", "backup", "change-password", "new-vault", "forget")
    secrets.add_argument("action", choices=actions)
    secrets.add_argument("name", nargs="?", default="", help="the secret to forget")
    add("doctor", doctor, "check the programs that aisync needs")
    return parser


def _machine() -> Machine:
    """This machine, with the marketplaces that were public at the last check."""
    machine = Machine.current()
    return replace(machine, public=PublicList(state_folder(machine) / "marketplaces.json"))


def _ask_hosts(machine: Machine) -> None:
    """Ask the public hosts if the marketplaces are public. A failure changes nothing."""
    if isinstance(machine.public, PublicList):
        machine.public.refresh(address(source) for source in marketplaces(machine).values())


def _engine(private: bool = False, run: str = "") -> Engine:
    machine = _machine()
    store = Store.open(machine)
    secrets, attended = _secret_store(store), terminal.attended()
    engine = partial(Engine, machine, store, secrets, attended, private=private)
    return engine(run=run) if run else engine()


def _engines() -> Iterator[Engine]:
    """The portable repository comes first, because it holds the shared rules."""
    first = _engine()
    yield first
    if "private" in first.store.connections:
        yield _engine(private=True, run=first.run)


def _title(engine: Engine) -> None:
    if engine.private:
        print("\nPrivate repository")


def show_status(args: argparse.Namespace) -> int:
    if args.json:
        parts = [engine.summary() for engine in _engines()]
        print(json.dumps({"version": 1, "repositories": parts}, indent=2, ensure_ascii=False))
    else:
        for engine in _engines():
            _title(engine)
            engine.status()
    return 0


def run_notice(args: argparse.Namespace) -> int:
    """A problem here must not disturb the start of a session, so there is no error text."""
    with suppress(Exception):
        engines = list(_engines())
        if args.fetch:
            for engine in engines:
                engine.fetch()
        else:
            if line := notice.text(engines):
                print(json.dumps({"systemMessage": line}))
            if any(notice.is_old(engine.repository) for engine in engines):
                notice.fetch_later(engines[0].store.folder)
    return 0


def show_diff(args: argparse.Namespace) -> int:
    if not any([engine.diff(args.item) for engine in _engines()]):
        print("No difference.")
    return 0


def run_sync(args: argparse.Namespace) -> int:
    left = 0
    _ask_hosts(_machine())
    for engine in _engines():
        _title(engine)
        if args.action == "pull":
            only = groups(args.only, GROUPS)
            result = engine.pull(yes=args.yes, dry_run=args.dry_run, only=only)
        else:
            result = engine.push(yes=args.yes, dry_run=args.dry_run)
        left += len(result.left)
    if args.action == "pull" and not args.dry_run:
        _ask_hosts(_machine())  # the pull can bring new marketplaces
    return 1 if left else 0


def run_setup(args: argparse.Namespace) -> int:
    machine, engine = _machine(), _engine()
    setup = Setup(
        engine,
        lambda: Connector(machine, engine.store),
        _engine,
        lambda: _ask_hosts(_machine()),  # the setup can bring new marketplaces
    )
    if not args.yes and not args.dry_run:
        _terminal("setup without --yes")
    result = setup.run(
        Source.read(args.source),
        guest=args.guest,
        yes=args.yes,
        dry_run=args.dry_run,
        only=groups(args.only, GROUPS),
    )
    return 1 if result.left else 0


def run_remove(args: argparse.Namespace) -> int:
    if terminal.agent():
        # The earlier files can have fewer limits for the agent, and the secrets go too.
        raise terminal.NoTerminal("run this command yourself in a terminal, not through an agent")
    return 1 if Removal(_engine()).run(yes=args.yes, keep_files=args.keep_files) else 0


def run_init(args: argparse.Namespace) -> int:
    _terminal("init")
    machine = _machine()
    with _engine().lock():
        store = Store.open(machine)
        connector = Connector(machine, store)
        if args.read_only:
            connector.read_only(args.read_only)
        else:
            connection = connector.init("private" if args.private else "portable")
            print(f"Connected to {connection.name}.")
    if args.private and not args.read_only:
        _ask_roles(store)
    if args.read_only:
        print("Connected. This machine can only pull.")
    else:
        print("Next: aisync check, then aisync push or aisync pull")
    return 0


def _ask_roles(store: Store) -> None:
    """A role selects the account items that a machine gets."""
    repository = Repository(store.private)
    rules = repository.tree(repository.remote_head).get("aisync.toml", b"")
    known = store.join(store.opted, b"", rules).roles
    if not known:
        return
    print(f"The private repository has items for these roles: {', '.join(known)}")
    text = input("Roles of this machine, with commas (empty for none): ")
    roles = [role.strip() for role in text.split(",") if role.strip()]

    def add(store: Store) -> None:
        for role in roles:
            store.add_role(role)

    if roles:
        _change(add)


def _change(action: Callable[[Store], object]) -> None:
    """A push or a pull in another window saves the store at its end, so wait for it."""
    with _engine().lock():
        store = Store.open(_machine())
        action(store)
        store.save()


def run_opt_in(args: argparse.Namespace) -> int:
    _terminal("opt-in")
    machine = _machine()
    store = Store.open(machine)
    item = _find(machine, store, args.item)
    role = args.role or input("Only machines with this role get the item. Role: ").strip()
    trial = Store.open(machine)
    trial.opt_in(item, role)  # an item that is not valid must not create a repository
    if "private" not in store.connections:
        print("Account items need a second private repository. It does not exist yet.")
        with _engine().lock():
            Connector(machine, Store.open(machine)).init("private")
    _change(lambda store: store.opt_in(item, role))
    print(f"{item.place} goes to the private repository, for the role {role}.")
    print("To send it, run: aisync push")
    return 0


def run_role(args: argparse.Namespace) -> int:
    if args.name:
        terminal.require("a role brings private items to this machine")
        _change(lambda store: store.add_role(args.name))
    store = Store.open(_machine())
    print("Roles of this machine: " + (", ".join(store.local.roles) or "none"))
    return 0


def run_export(args: argparse.Namespace) -> int:
    file = Path(args.file)
    if file.exists():
        raise StoreError(f"{file} exists already")
    _ask_hosts(_machine())
    engine = _engine()
    content = engine.export(full=args.full, with_secrets=args.with_secrets)
    write_private(file, content)
    print(f"{file}: {len(content)} bytes")
    return 1 if engine.stopped else 0


def run_restore(args: argparse.Namespace) -> int:
    try:
        content = Path(args.file).read_bytes()
    except OSError as error:
        raise StoreError(f"cannot read {args.file}: {error.strerror}") from None
    only = groups(args.only, GROUPS)
    result = _engine().restore(content, yes=args.yes, dry_run=args.dry_run, only=only)
    return 1 if result.left else 0


def _terminal(command: str) -> None:
    terminal.require(f"{command} asks questions")


def _find(machine: Machine, store: Store, name: str) -> Item:
    items = [i for group in collect(machine).values() for i in store.apply(group or [])]
    item = next((i for i in items if i.place == name), None)
    if item is None:
        raise StoreError(f"no such item: {name}")
    return item


def doctor(_: argparse.Namespace) -> int:
    checks = run_checks()
    for check in checks:
        state = "ok" if check.ok else ("missing" if check.required else "note")
        print(f"{state:8} {check.name}: {check.detail}")
    return 0 if all(c.ok or not c.required for c in checks) else 1


def show_inventory(args: argparse.Namespace) -> int:
    machine = _machine()
    store = Store.open(machine)
    shown = {
        name: None if items is None else [i for i in store.apply(items) if args.all or _visible(i)]
        for name, items in collect(machine).items()
    }
    if args.json:
        data = {n: None if i is None else [x.to_dict() for x in i] for n, i in shown.items()}
        print(json.dumps(data, indent=2))
    else:
        _print_inventory(shown)
    return 0


def _print_inventory(shown: Mapping[str, list[Item] | None]) -> None:
    for name, items in shown.items():
        title = TOOLS[name][0]
        if items is None:
            print(f"{title}: not installed\n")
            continue
        print(title if items else f"{title}: nothing to sync")
        for cls in SyncClass:
            group = [i for i in items if i.cls is cls]
            if group:
                print(f"  {cls} ({len(group)})")
            for item in group:
                print(clean(f"    {_label(item)}"))
        print()


def show_check(args: argparse.Namespace) -> int:
    machine = _machine()
    _ask_hosts(machine)
    store = Store.open(machine)
    options = {"known": _secret_store(store).all(), **_engine().facts()}
    if args.target:
        report = analyze(machine, store, (args.target,), **options)
    else:
        report = analyze(machine, store, SYSTEMS, store.profiles(), **options)
    problems = []
    for engine in _engines():
        try:
            report.findings += engine.held_secrets()
        except ERRORS as error:  # for example, the repository needs a newer version
            problems.append(str(error))
    problems = list(dict.fromkeys(problems))
    if args.json:
        data = _report_data(report) | {"replaced_secrets": ". ".join(problems) or "complete"}
        print(json.dumps(data, indent=2))
    else:
        _print_report(report)
        for problem in problems:
            print(clean(f"The search for replaced secrets did not finish: {problem}"))
    return 1 if report.blocked else 0


def _report_data(report: Report) -> dict:
    return {
        "checked": report.checked,
        "findings": [f.to_dict() for f in report.findings],
        "accepted": len(report.accepted),
        "secret_scan": report.scan_error or "complete",
        "undecided": [i.place for i in report.undecided],
        "local_only": [i.place for i in report.local_only],
    }


def _print_report(report: Report) -> None:
    for severity in Severity:
        group = report.of(severity)
        if group:
            print(f"{severity} ({len(group)})")
        for finding in group:
            systems = f" [{', '.join(finding.targets)}]" if finding.targets else ""
            print(clean(f"  {finding.place}\n    {finding.message}{systems}"))
    print(
        f"{counted(report.checked, 'item')} checked, {counted(len(report.findings), 'finding')}, "
        f"{len(report.accepted)} accepted, {len(report.undecided)} undecided, "
        f"{len(report.local_only)} local only"
    )
    if report.scan_error:
        print(f"The secret scan is not complete: {report.scan_error}. A push stops without it.")
    open_ = [*report.of(Severity.BLOCK), *report.of(Severity.WARN)]
    if report.undecided or any(f.check != HELD for f in open_):  # only a push asks about that one
        print("To decide: aisync resolve")


def run_resolve(_: argparse.Namespace) -> int:
    _terminal("resolve")
    machine = _machine()
    _ask_hosts(machine)
    print()
    engine = _engine()
    with engine.lock():
        store = engine.store = Store.open(machine)  # `facts` must see each new decision
        report = resolve(machine, store, secrets=_secret_store(store), **engine.facts())
    _print_report(report)
    return 0


def _secret_store(store: Store) -> SecretStore:
    return SecretStore(store.folder, system_keychain())


def run_secrets(args: argparse.Namespace) -> int:
    machine = _machine()
    store = Store.open(machine)
    if args.action == "list":
        return secretcli.show(store, _secret_store(store))
    if store.guest and args.action != "fill":
        raise InitStopped(GUEST)
    secretcli.require_terminal()
    engine = _engine()
    # A pull that waits for an answer writes the vault and the values at its end.
    with engine.lock():
        return _change_secrets(args, engine)


def _change_secrets(args: argparse.Namespace, engine: Engine) -> int:
    machine = _machine()
    store = Store.open(machine)
    if store.guest and args.action != "fill":
        raise InitStopped(GUEST)
    secrets = _secret_store(store)
    if args.action == "forget":
        search = partial(secretcli.holders, machine, store)
        return secretcli.forget(secrets, args.name, places=search)
    if args.action == "fill":
        return 1 if secretcli.fill(store, secrets) else 0
    if args.action == "change-password":
        secretcli.change_password(store)
        return 0
    known = secrets.all()
    report = analyze(machine, store, known=known, **engine.facts())
    values = known | {s.name: s.value for s in report.secrets}
    purposes = {s.name: s.purpose for s in report.secrets} | secrets.purposes
    fresh = args.action == "new-vault"
    return 0 if secretcli.backup(store, values, purposes, fresh=fresh) else 1


def run_classify(args: argparse.Namespace) -> int:
    machine = _machine()
    with _engine().lock():
        store = Store.open(machine)
        item = _find(machine, store, args.item)
        wanted = SyncClass(args.cls)
        # Values of this machine go to the private repository, so this class counts too.
        # The class also removes a limit, for example to the private repository or to a role.
        limits = item.private or item.role or item.systems
        if wanted in (SyncClass.SYNC, SyncClass.MACHINE) and (wanted is not item.cls or limits):
            terminal.require("with this class, the item can leave this machine")
        moves = item.private and wanted is SyncClass.SYNC
        store.choose(item, wanted)
        store.save()
    print(f"{item.place}: {args.cls}")
    if moves:
        print("The next push sends it to the portable repository, and not to the private one.")
    return 0


def run_marker(_: argparse.Namespace) -> int:
    """The term comes from a prompt, so that it does not stay in the shell history."""
    _terminal("marker")
    term = input("Term, for example a client name: ").strip()
    if len(term) < SHORTEST:
        raise StoreError(f"a term needs at least {SHORTEST} characters")
    if term.lower() in OWN_WORDS:
        raise StoreError("each repository of aisync holds this word, so it cannot be a term")
    with _engine().lock():
        store = Store.open(_machine())
        if term.lower() not in (m.lower() for m in store.markers):
            store.markers.append(term)
            store.save()
    print(f"This machine has {counted(len(store.markers), 'term')} of your own")
    return 0


def _visible(item: Item) -> bool:
    return item.cls is not SyncClass.NEVER


def _label(item: Item) -> str:
    text = " > ".join((item.path, *item.key))
    if item.link_target:
        text += f" -> {item.link_target}"
    return f"{text}  ({item.note})" if item.note else text


if __name__ == "__main__":
    raise SystemExit(main())
