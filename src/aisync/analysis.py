"""Run the checks on the items that a push would send."""

import shutil
import subprocess
from collections.abc import Callable, Iterable, Iterator, Mapping
from dataclasses import dataclass, field, replace

from . import checks, extensions
from .content import Piece, files_of, left_out, pieces, value_of
from .extensions import read_json
from .findings import SYSTEMS, Finding, Severity
from .herdr import app_fonts
from .inventory import collect, locate
from .keycheck import key_findings
from .machine import Machine
from .markers import collect_markers, marker_pattern
from .model import Item, SyncClass
from .secrets import Placeholders, Scan, Scanner, Secret, gitleaks, masked, scan_items
from .shell import commands_of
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
    scan_error: str = ""  # nothing can leave the machine without a complete secret scan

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
) -> Report:
    """`known` holds the stored secrets of this machine. `scan` replaces gitleaks in tests.

    `mine` selects the items of one repository. Items of the private repository belong to one
    account or machine, so without `portable` only secrets and broken files count.
    """
    targets, which = tuple(targets), which or machine.which
    variables = Variables.of(machine, {k: v for k, v in store.variables().items() if v})
    kinds = collect_markers(machine, store.markers)
    pattern = marker_pattern(kinds)
    report, names, found = Report(), [], []
    needs: dict[str, list[Item]] = {}
    groups: list[tuple[Item, list[Piece]]] = []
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
        if item.error or not mine(item):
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
        found += _link(item, variables)
        found += checks.commands(item, lines)
        found += checks.servers(item, parts, servers)
        found += checks.left_out(item, *left_out(machine, item))
        if item.tool == "herdr-app" and item.group == "styling" and item.path.endswith(".json"):
            data = value if item.key else read_json(locate(machine, item))
            if checks.named_fonts(data):
                found += checks.fonts(item, data, app_fonts(machine), machine.os)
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

    result = scan_items(groups, variables, Placeholders(known or {}), accepted, scan)
    report.secrets, report.scan_error = result.secrets, result.error
    found += _secrets(result, known or {})
    for piece, text in result.portable if portable else ():
        found += checks.paths(piece, text)
        found += checks.machine_values(piece, text, machine.hostname)
        found += checks.markers(piece, text, pattern, kinds)
        found += checks.scripts(piece)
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
        yield Finding(
            "secret",
            Severity.BLOCK,
            piece.item,
            text,
            value,
            where=piece.file or " > ".join(piece.key[len(piece.item.key) :]),
            line=0 if piece.structured else line,
            proposal="placeholder",
            private=True,
        )


def _link(item: Item, variables: Variables) -> list[Finding]:
    target = variables.capture(item.link_target.replace("\\", "/"))
    if target.startswith("/") or target[1:2] == ":":
        text = "links to a folder that other machines do not have"
        return [Finding("path", Severity.WARN, item, text, target, proposal="machine")]
    return []


def _programs(needs, machine, targets, profiles, which) -> list[Finding]:
    found = []
    for name, items in sorted(needs.items()):
        users = ", ".join(sorted({i.place for i in items})[:3])
        for profile in profiles:
            if profile.programs and name not in profile.programs:
                text = f"{profile.id} does not have {name}, which {users} needs"
                found.append(
                    Finding(
                        "program",
                        Severity.WARN,
                        items[0],
                        text,
                        f"{profile.id}:{name}",
                        targets=(profile.os,),
                        private=True,
                    )
                )
        if machine.os in targets and which(name) is None:
            text = f"this machine does not have {name}, which {users} needs"
            found.append(
                Finding(
                    "program",
                    Severity.WARN,
                    items[0],
                    text,
                    name,
                    targets=(machine.os,),
                    private=True,
                )
            )
        others = tuple(t for t in targets if t != machine.os)
        if others:
            text = f"needs {name} on each machine"
            found.append(Finding("program", Severity.INFO, items[0], text, name, targets=others))
    return found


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
                        private=True,
                    )
                )
    return found


def tool_versions(which: Callable[[str], object] = shutil.which) -> dict[str, str]:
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
