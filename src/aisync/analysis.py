"""Run the checks on the items that a push would send."""

import os
import re
import subprocess
from collections.abc import Callable, Iterable, Iterator, Mapping
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any

from . import checks, extensions
from .adapter import load_adapter
from .claude import mcp_class
from .content import Piece, files_of, left_out, names_of, pieces, value_of
from .documents import DocumentError, load, parse, strings
from .extensions import read_json
from .findings import SYSTEMS, Finding, Severity
from .herdr import app_fonts
from .inventory import collect, locate
from .keycheck import key_findings
from .machine import Machine
from .markers import collect_markers, marker_pattern
from .model import Item, SyncClass
from .programs import find
from .secrets import Other, Placeholders, Scan, Scanner, Secret, gitleaks, masked, scan_items
from .shell import commands_of
from .state import Blob, State, is_data, kind_of
from .store import Decision, Profile, Store, fingerprint
from .variables import Variables


@dataclass
class Report:
    findings: list[Finding] = field(default_factory=list)
    accepted: list[Finding] = field(default_factory=list)
    undecided: list[Item] = field(default_factory=list)
    local_only: list[Item] = field(default_factory=list)
    checked: int = 0
    secrets: list[Secret] = field(default_factory=list)
    pattern: re.Pattern[str] | None = None  # the markers, for the last check of a push
    kinds: Mapping[str, str] = field(default_factory=dict, repr=False)
    scan_error: str = ""  # nothing can leave the machine without a complete secret scan
    earlier: dict[str, str] = field(default_factory=dict)  # new names of replaced secrets

    def of(self, severity: Severity) -> list[Finding]:
        return [f for f in self.findings if f.severity is severity]

    @property
    def blocked(self) -> bool:
        return bool(self.of(Severity.BLOCK) or self.scan_error)


def analyze(
    machine: Machine,
    store: Store,
    targets: Iterable[str] = SYSTEMS,
    profiles: Iterable[Profile] = (),
    which: Callable[[str], object] | None = None,
    known: Mapping[str, str] | None = None,
    scan: Scanner | None = None,
    mine: Callable[[Item], bool] = lambda item: item.cls is SyncClass.SYNC and not item.private,
    portable: bool = True,
    base: State | None = None,
    theirs: Callable[[Item], bool] = lambda item: False,
    other: Other | None = None,
) -> Report:
    """`known` holds the stored secrets of this machine. `scan` replaces gitleaks in tests.
    `base` is the last synced state.

    `mine` selects the items of one repository. Items of the private repository belong to one
    account or machine, so without `portable` only secrets and broken files count. `theirs`
    selects the items of the other repository of this machine.
    """
    targets, which = tuple(targets), which or machine.which
    variables = Variables.of(machine, {k: v for k, v in store.variables().items() if v})
    kinds = collect_markers(machine, store.markers)
    pattern = marker_pattern(kinds)
    report, names, found = Report(pattern=pattern, kinds=kinds), [], []
    needs: dict[str, list[Item]] = {}
    groups: list[tuple[Item, list[Piece]]] = []
    other = replace(other, groups=[]) if other else Other()
    items = [i for group in collect(machine).values() for i in store.apply(group or [])]
    servers = {checks.server_id(i.key[1]): i for i in items if i.key[:1] == ("mcpServers",)}
    for item in items:
        if item.error:
            found.append(
                Finding("syntax", Severity.BLOCK, item, item.error, item.error, proposal="repair")
            )
        elif item.cls is SyncClass.ASK:
            report.undecided.append(item)
        elif item.cls in (SyncClass.ACCOUNT, SyncClass.MACHINE):
            report.local_only.append(item)
        if not item.error and not mine(item) and theirs(item):
            other.groups.append((item, list(pieces(machine, item))))
        if item.error or not mine(item):
            continue
        if not item.key and is_data(item.file) and (error := _broken(machine, item)):
            found.append(Finding("syntax", Severity.BLOCK, item, error, error, proposal="repair"))
            continue
        report.checked += 1
        parts = list(pieces(machine, item))
        groups.append((item, parts))
        value = value_of(machine, item) if item.key else None
        lines = commands_of(item, value)
        if not item.key:
            names += [(item, name) for name, _ in files_of(machine, item)]
        if not portable:
            continue
        found += checks.marker_names(item, names_of(machine, item), pattern, kinds)
        found += _link(item, variables, machine)
        found += checks.commands(item, lines)
        found += checks.servers(item, parts, servers)
        found += checks.left_out(item, *left_out(machine, item))
        if item.tool == "herdr-app" and item.group == "styling" and item.path.endswith(".json"):
            data = {item.key[-1]: value} if item.key else read_json(locate(machine, item))
            if checks.named_fonts(data):
                found += checks.fonts(item, data, app_fonts(machine), _system(machine))
        for piece in parts:
            found += _plugin_servers(piece)
        folder = None
        if item.key[:1] == ("enabledPlugins",) and value is True:
            folder = extensions.installed_folder(machine, item.key[1])
        if folder:
            lines = extensions.plugin_commands(folder)
            found += checks.plugin(item, lines, extensions.sensitive_options(folder))
        for program in checks.programs_of(item, parts, lines):
            needs.setdefault(program, []).append(item)
    if scan is None and (program := machine.which("gitleaks")):
        scan = gitleaks(program)

    def accepted(item: Item, value: str) -> bool:
        return store.accepts(Decision(item.file, item.key, "secret", fingerprint(value)))

    result = scan_items(groups, variables, Placeholders(known or {}), accepted, scan, base, other)
    report.secrets, report.scan_error = result.secrets, result.error
    report.earlier = result.earlier
    found += _secrets(result, known or {})
    for piece, text in result.portable if portable else ():
        found += checks.paths(piece, text)
        found += checks.machine_values(piece, text, machine.hostname)
        found += checks.private_hosts(piece)
        found += checks.markers(piece, text, pattern, kinds)
        found += checks.scripts(piece)
        found += checks.encoding(piece)
    for piece, text in result.broken:
        found.append(Finding("round-trip", Severity.BLOCK, piece.item, text, text, piece.file))
    if not portable:
        _sort(report, store, found)
        return report
    found += checks.file_names(names)
    found += key_findings(machine, store, items)
    found += _programs(needs, machine, targets, profiles, which)
    found += _versions(items, machine, profiles, which)
    _sort(report, store, _for_targets(found, targets, profiles))
    return report


def _broken(machine: Machine, item: Item) -> str:
    """A file that syncs as a whole, for example `keybindings.json`, has no walk before."""
    try:
        load(locate(machine, item), kind_of(item.file))
    except DocumentError as error:
        return str(error)
    except OSError:
        return "cannot read the file"
    return ""


def arriving(
    machine: Machine, store: Store, file: str, key: tuple[str, ...], value: Any, live: Any
) -> Iterator[str]:
    """Problems on this machine with content that a pull or a restore brings.

    `live` is the value with the real folders of this machine.
    """
    tool, _, path = file.partition("/")
    item = Item(tool, path, SyncClass.SYNC, key=key, executable=True)
    if isinstance(value, Blob):
        parts = [] if value.text is None else [Piece(item, value.text)]
        lines: list[str] = []
    else:
        parts = [Piece(item, text, key=place) for place, text in strings(value, key)]
        lines = list(extensions.commands_in({key[-1] if key else "": live}))
    found = list(checks.commands(item, lines))
    for piece in parts:
        found += [*checks.paths(piece, piece.text), *checks.scripts(piece)]
    said = set()
    for finding in found:
        here = not finding.targets or _system(machine) in finding.targets
        exists = finding.check == "path" and os.path.lexists(finding.evidence)
        known = finding.message in said or store.accepts(finding.decision)
        if here and finding.severity is not Severity.INFO and not exists and not known:
            said.add(finding.message)
            yield finding.message


def _secrets(result: Scan, known: Mapping[str, str]) -> Iterator[Finding]:
    for secret in result.secrets:
        decided = secret.name in known or secret.value in known.values()
        text = f"holds a secret, {masked(secret.value)}. The placeholder is {secret.name}"
        yield Finding(
            "secret",
            Severity.INFO if decided else Severity.WARN,
            secret.item,
            text,
            secret.value,
            where=" > ".join(secret.key[len(secret.item.key) :]),
            secret_name=secret.name,
            proposal="placeholder",
            private=True,
        )
    for piece, line, rule, value in result.in_text:
        text = f"holds a secret, {masked(value)}. The rule is {rule}"
        if piece.number:
            text = f"holds a secret as a number, {masked(value)}. Write it in quotes, so that a "
            text += "placeholder can take its place"
        yield Finding(
            "secret",
            Severity.BLOCK,
            piece.item,
            text,
            value,
            where=piece.file or " > ".join(piece.key[len(piece.item.key) :]),
            line=0 if piece.structured else line,
            proposal="quotes" if piece.number else "placeholder",
            private=True,
        )


def _plugin_servers(piece: Piece) -> Iterator[Finding]:
    """The servers in the files of a plugin sync with the plugin, so they have no own class."""
    if piece.structured or not piece.name.endswith((".mcp.json", ".claude-plugin/plugin.json")):
        return
    try:
        data = parse(piece.text, "json").data
    except DocumentError:
        return
    servers = data.get("mcpServers", data if piece.name.endswith(".mcp.json") else {})
    for name, server in servers.items() if isinstance(servers, Mapping) else ():
        cls, note = mcp_class(server)
        if cls is not SyncClass.SYNC:
            text = f"holds the MCP server {name}: {note}"
            yield Finding(
                "server", Severity.WARN, piece.item, text, name, piece.file, proposal="account"
            )


def _link(item: Item, variables: Variables, machine: Machine) -> list[Finding]:
    """A link syncs as a link. Its target syncs only if it is an item of the tool."""
    if not item.link_target:
        return []
    target = variables.capture(item.link_target.replace("\\", "/"))
    place = locate(machine, item)
    root = load_adapter(item.tool).folder(machine)
    inside = Path(os.path.normpath(place.parent / item.link_target)).is_relative_to(root)
    if inside and place.exists():
        return []
    text = "links to a place that does not sync, so the link has no target on another machine"
    return [Finding("path", Severity.WARN, item, text, target, proposal="machine")]


def _programs(needs, machine, targets, profiles, which) -> list[Finding]:
    found = []
    for name, items in sorted(needs.items()):
        users = ", ".join(sorted({i.place for i in items})[:3])
        for profile in profiles:
            if name in profile.missing:
                text = f"{profile.id} does not have {name}, which {users} needs"
                found.append(
                    Finding(
                        "program",
                        Severity.WARN,
                        items[0],
                        text,
                        f"{profile.id}:{name}",
                        targets=(profile.os,),
                        proposal="install",
                        private=True,
                    )
                )
        if _is_target(machine, targets) and which(name) is None:
            text = f"this machine does not have {name}, which {users} needs"
            found.append(
                Finding(
                    "program",
                    Severity.WARN,
                    items[0],
                    text,
                    name,
                    targets=(_system(machine),),
                    proposal="install",
                    private=True,
                )
            )
        others = tuple(t for t in targets if t not in (machine.os, _system(machine)))
        if others:
            text = f"needs {name} on each machine"
            found.append(
                Finding(
                    *("program", Severity.INFO, items[0], text, name),
                    targets=others,
                    proposal="install",
                )
            )
    return found


def _system(machine: Machine) -> str:
    """WSL has the findings of Linux."""
    return "linux" if machine.os == "wsl" else machine.os


def _is_target(machine: Machine, targets) -> bool:
    return machine.os in targets or _system(machine) in targets


def _versions(items, machine, profiles, which) -> list[Finding]:
    profiles = [p for p in profiles if p.tools]
    if not profiles:
        return []
    here = tool_versions(which)
    found = []
    for profile in profiles:
        for tool, version in here.items():
            other = profile.tools.get(tool, "")
            first = next((i for i in items if i.tool.startswith(tool)), None)
            if first and checks.older(other, version):
                text = f"{profile.id} has {tool} {other}, which is older than {version}"
                found.append(
                    Finding(
                        "version",
                        Severity.WARN,
                        replace(first, key=()),
                        text,
                        text,
                        targets=(profile.os,),
                        proposal="install",
                        private=True,
                    )
                )
    return found


def tool_versions(which: Callable[[str], object] = find) -> dict[str, str]:
    versions = {}
    for tool in ("claude", "herdr"):
        program = which(tool)
        if not program:
            continue
        try:
            result = subprocess.run(
                [str(program), "--version"], capture_output=True, text=True, timeout=15, check=False
            )
        except (OSError, subprocess.TimeoutExpired):
            continue
        number = next((w for w in result.stdout.split() if w[:1].isdigit()), "")
        if number:
            versions[tool] = number
    return versions


def _for_targets(found: list[Finding], targets, profiles) -> list[Finding]:
    """Keep the findings that matter for the targets. WSL has the findings of Linux."""
    wanted = set(targets) | {p.os for p in profiles}
    wanted |= {"linux"} if "wsl" in wanted else set()
    result: Mapping[tuple, Finding] = {}
    for finding in found:
        reach = set(finding.item.systems or SYSTEMS)
        hit = tuple(t for t in finding.targets if t in wanted and t in reach)
        if finding.targets and not hit:
            continue
        finding = replace(finding, targets=hit)
        place = (finding.decision, finding.where, finding.line, finding.severity, finding.message)
        result.setdefault(place, finding)
    return list(result.values())


def _sort(report: Report, store: Store, found: list[Finding]) -> None:
    order = list(Severity)
    found.sort(key=lambda f: (order.index(f.severity), f.item.file, f.item.key, f.where, f.line))
    for finding in found:
        never = finding.check in ("syntax", "round-trip")
        accepted = not never and store.accepts(finding.decision)
        (report.accepted if accepted else report.findings).append(finding)
