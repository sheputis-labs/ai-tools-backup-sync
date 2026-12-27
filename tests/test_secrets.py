import json
import os
import re
from functools import partial
from types import SimpleNamespace

import pytest
from conftest import write
from keyring.backend import KeyringBackend
from keyring.errors import KeyringError, PasswordDeleteError

from aisync import cli, secretcli, vault
from aisync.analysis import analyze
from aisync.content import pieces, value_of
from aisync.inventory import collect
from aisync.machine import Machine
from aisync.model import Item, SyncClass
from aisync.resolve import resolve
from aisync.secretcli import NoTerminal
from aisync.secrets import MissingSecrets, Placeholders, ScanError, capture_item, in_value
from aisync.secretstore import SecretStore
from aisync.store import Store
from aisync.variables import Variables
from aisync.vault import Entry, VaultError, WrongPassword

PASSWORD = "invented long password 1"
PROSE = "INVENTED-prose-secret-0001"


class Memory(KeyringBackend):
    priority = 1

    def __init__(self, limit=10_000):
        super().__init__()
        self.data, self.limit = {}, limit

    def get_password(self, service, username):
        return self.data.get((service, username))

    def set_password(self, service, username, password):
        if len(password) > self.limit:
            raise KeyringError("too long")
        self.data[service, username] = password

    def delete_password(self, service, username):
        if self.data.pop((service, username), None) is None:
            raise PasswordDeleteError


def no_hits(text):
    return []


def finds(*values):
    def scan(text):
        lines = text.split("\n")
        return [(n, "fake-rule", v) for n, t in enumerate(lines, 1) for v in values if v in t]

    return scan


def servers(mac, **values):
    write(mac.home / ".claude.json", {"mcpServers": values})


def secrets_in(mac, scan=no_hits, known=None):
    return analyze(mac, Store.open(mac), scan=scan, known=known)


def test_mcp_values(mac):
    servers(
        mac,
        one={
            "command": "npx",
            "args": ["-y", "pkg", "--api-key", "ARG-VALUE-1", "--token=ARG-VALUE-2", "--port", "1"],
            "env": {
                "API_TOKEN": "ENV-VALUE-1",
                "ODD_NAME": "ENV-VALUE-2-with-any-text",
                "DEBUG": "true",
                "PORT": "8080",
                "BASE": "https://example.com/x",
                "DB": "postgres://u:DB-VALUE-1@example.com/x",
                "FROM_SHELL": "${MY_TOKEN}",
            },
        },
    )
    found = {s.value: s.name for s in secrets_in(mac).secrets if s.item.path == ".claude.json"}
    assert found == {
        "ARG-VALUE-1": "ONE_3",
        "ARG-VALUE-2": "ONE_4",
        "ENV-VALUE-1": "ONE_API_TOKEN",
        "ENV-VALUE-2-with-any-text": "ONE_ODD_NAME",
        "postgres://u:DB-VALUE-1@example.com/x": "ONE_DB",
    }


def test_headers_keep_the_scheme(mac):
    server = {
        "url": "https://mcp.example.com",
        "headers": {"Authorization": "Bearer HEAD-VALUE-1", "Accept": "text/plain"},
    }
    servers(mac, web=server)
    store = Store.open(mac)
    item = next(i for i in collect(mac)["claude"] if i.key == ("mcpServers", "web"))
    store.choose(item, SyncClass.SYNC)
    store.save()
    report = secrets_in(mac)
    assert [s.value for s in report.secrets if s.item.key == item.key] == ["HEAD-VALUE-1"]
    portable = capture_item(
        value_of(mac, item), item.key, Variables.of(mac), Placeholders(), report.secrets
    )
    assert portable["headers"] == {
        "Authorization": "Bearer ${aisync:secret:WEB_AUTHORIZATION}",
        "Accept": "text/plain",
    }


@pytest.mark.parametrize(
    ("name", "value", "secret"),
    [
        ("accessToken", "abc", True),
        ("password", "123456789", True),
        ("maxTokens", "32000", False),
        ("apiKeyHelper", "~/bin/get-key.sh", False),
        ("model", "opus", False),
        ("clientSecret", "$SECRET", False),
    ],
)
def test_key_names(name, value, secret):
    from aisync.content import Piece

    piece = Piece(Item("claude", "settings.json", SyncClass.SYNC), value, key=("x", name))
    assert bool(list(in_value(piece))) is secret


def test_secret_in_prose_blocks_and_is_masked(mac, monkeypatch, capsys):
    write(mac.home / ".claude/AGENTS.md", f"line\nUse {PROSE} here\n")
    report = secrets_in(mac, finds(PROSE))
    found = [f for f in report.findings if f.check == "secret" and f.item.path == "AGENTS.md"]
    assert [(f.severity.value, f.line) for f in found] == [("block", 2)]
    assert PROSE not in repr(report) and "26 characters" in found[0].message
    monkeypatch.setattr(Machine, "current", lambda: mac)
    monkeypatch.setattr(cli, "analyze", lambda *a, **k: report)
    for arguments in (["check"], ["check", "--json"]):
        assert cli.main(arguments) == 1
        assert PROSE not in capsys.readouterr().out


def test_no_scan_means_no_push(mac, monkeypatch, capsys):
    def fails(text):
        raise ScanError("gitleaks did not finish")

    assert analyze(mac, Store.open(mac)).blocked
    assert secrets_in(mac, fails).scan_error == "gitleaks did not finish"
    assert secrets_in(mac, fails).blocked
    monkeypatch.setattr(Machine, "current", lambda: mac)
    assert cli.main(["check"]) == 1
    assert "gitleaks is not installed" in capsys.readouterr().out


def test_resolve_stores_a_secret_or_accepts_it(mac):
    write(mac.home / ".claude/AGENTS.md", f"Use {PROSE} and NOT-A-SECRET-22\n")
    store, secrets = Store.open(mac), SecretStore(Store.open(mac).folder, Memory())
    scan, said = finds(PROSE, "NOT-A-SECRET-22"), []

    def ask(prompt):
        if "Name of the secret" in prompt:
            return "my_prose_key"
        text = "\n".join(said[-6:])
        if "AGENTS.md" in text and "holds a secret" in text:
            return "k" if "(26" in text else "a"
        return "k" if "holds a secret" in text else "s"

    report = resolve(mac, store, ask, said.append, secrets, scan)
    assert not [f for f in report.findings if f.check == "secret" and f.severity != "info"]
    assert secrets.get("MY_PROSE_KEY") == PROSE
    assert secrets.get("LOCAL_API_TOKEN") == "FAKE-mcp-value"
    files = [f for f in store.folder.rglob("*") if f.is_file()]
    assert files
    for file in files:
        text = file.read_text("utf-8")
        assert PROSE not in text and "FAKE-mcp-value" not in text and "NOT-A-SECRET" not in text
    assert PROSE not in "\n".join(said)
    assert "secret" not in (store.portable / "aisync.toml").read_text("utf-8")


def test_changed_secret_keeps_its_placeholder(mac):
    known = {"LOCAL_API_TOKEN": "OLD-VALUE-000"}
    report = secrets_in(mac, known=known)
    secret = next(s for s in report.secrets if s.item.key == ("mcpServers", "local"))
    assert (secret.name, secret.value) == ("LOCAL_API_TOKEN", "FAKE-mcp-value")
    renamed = secrets_in(mac, known={"CHOSEN_NAME": "FAKE-mcp-value"})
    assert "CHOSEN_NAME" in {s.name for s in renamed.secrets}


def test_stored_secret_is_replaced_everywhere(mac):
    known = Placeholders({"KEY": "VALUE-12345678", "PIN": "1234"})
    variables = Variables.of(mac)
    home = mac.home.as_posix()
    text = f"{home}/x VALUE-12345678 1234 ${{aisync:secret:FAKE}}"
    portable = known.capture(text, variables)
    assert portable == ("${aisync:home}/x ${aisync:secret:KEY} 1234 ${aisync:escape}secret:FAKE}")
    assert known.render(portable, variables) == text
    with pytest.raises(MissingSecrets, match="KEY"):
        Placeholders().render(portable, variables)


def test_a_secret_value_is_never_read_as_a_token(mac):
    value = "${aisync:home}/${aisync:secret:OTHER}"
    known, variables = Placeholders({"KEY": value}), Variables.of(mac)
    portable = known.capture(f"x {value} y", variables)
    assert portable == "x ${aisync:secret:KEY} y"
    assert known.render(portable, variables) == f"x {value} y"


def test_secret_inside_a_windows_path():
    variables = Variables({"home": "C:/Users/sam"}, windows=True)
    known = Placeholders({"KEY": "VALUE-12345678"})
    text = "C:\\Users\\sam\\x\\VALUE-12345678\\y"
    portable = known.capture(text, variables)
    assert "VALUE" not in portable and "sam" not in portable
    assert known.render(portable, variables) == text


def test_a_new_value_cannot_take_a_name_in_use(mac):
    server = {"command": "x", "env": {"API_TOKEN": "NEW-VALUE-1"}}
    servers(mac, one=server, two={"command": "x", "env": {"API_TOKEN": "STORED-VALUE"}})
    report = secrets_in(mac, known={"ONE_API_TOKEN": "STORED-VALUE"})
    names = {s.value: s.name for s in report.secrets if s.item.path == ".claude.json"}
    assert names == {"NEW-VALUE-1": "ONE_API_TOKEN_2", "STORED-VALUE": "ONE_API_TOKEN"}


def test_resolve_updates_a_changed_secret(mac):
    store = Store.open(mac)
    secrets = SecretStore(store.folder, Memory())
    secrets.put("LOCAL_API_TOKEN", "OLD-VALUE-000")
    said = []

    resolve(mac, store, lambda prompt: "s", said.append, secrets, no_hits)
    assert "LOCAL_API_TOKEN has a new value" in "\n".join(said)
    assert "FAKE-mcp-value" not in "\n".join(said)
    assert secrets.get("LOCAL_API_TOKEN") == "FAKE-mcp-value"


def test_whole_configuration_has_no_secret_in_portable_form(machine):
    """Round trip of each item that syncs, on each system."""
    store, variables = Store.open(machine), Variables.of(machine)
    report = analyze(machine, store, scan=no_hits)
    values = {s.name: s.value for s in report.secrets}
    assert values
    for item in [i for group in collect(machine).values() for i in group or []]:
        if item.cls is SyncClass.SYNC and item.key:
            own = [s for s in report.secrets if s.item.file == item.file]
            live = value_of(machine, item)
            text = json.dumps(capture_item(live, item.key, variables, Placeholders(), own))
            assert not [v for v in values.values() if v in text]
        assert list(pieces(machine, item)) is not None


@pytest.mark.parametrize("keychain", [None, Memory(), Memory(limit=5)])
def test_secret_store(tmp_path, keychain):
    store = SecretStore(tmp_path, keychain)
    in_keychain = store.put("A", "value-123", "purpose")
    assert in_keychain is (keychain is not None and keychain.limit > 5)
    again = SecretStore(tmp_path, keychain)
    assert again.all() == {"A": "value-123"}
    assert again.purposes == {"A": "purpose"}
    assert again.in_file == ([] if in_keychain else ["A"])
    if not in_keychain and os.name != "nt":
        assert (tmp_path / "secret-values.json").stat().st_mode & 0o077 == 0
    again.delete("A")
    assert SecretStore(tmp_path, keychain).all() == {}
    assert again.get("A") is None


def test_vault_content_and_password():
    content = vault.seal({"A": Entry("VALUE-1", "use", "2026")}, PASSWORD)
    assert content.startswith(b"age-encryption.org/v1\n-> scrypt")
    assert b"VALUE-1" not in content
    assert vault.unseal(content, PASSWORD) == {"A": Entry("VALUE-1", "use", "2026")}
    with pytest.raises(WrongPassword):
        vault.unseal(content, PASSWORD + "x")
    with pytest.raises(VaultError, match="16 characters"):
        vault.seal({}, "123456789")
    with pytest.raises(VaultError, match="repeats"):
        vault.seal({}, "a" * 20)


def test_a_busy_computer_is_no_wrong_password(monkeypatch):
    content, calls = vault.seal({"A": Entry("VALUE-1")}, PASSWORD), []
    real = vault.pyrage.passphrase.decrypt
    monkeypatch.setattr(vault, "PAUSE", 0)

    def decrypt(data, password, stops):
        calls.append(1)
        if len(calls) <= stops:
            raise vault.pyrage.DecryptError("Excessive work parameter for passphrase.")
        return real(data, password)

    library = SimpleNamespace(DecryptError=vault.pyrage.DecryptError)
    monkeypatch.setattr(vault, "pyrage", library)
    library.passphrase = SimpleNamespace(decrypt=partial(decrypt, stops=1))
    assert vault.unseal(content, PASSWORD)["A"].value == "VALUE-1"
    library.passphrase = SimpleNamespace(decrypt=partial(decrypt, stops=99))
    with pytest.raises(VaultError, match="too slow or too busy") as error:
        vault.unseal(content, PASSWORD)
    assert not isinstance(error.value, WrongPassword)
    # The real library uses these words for a file that needs a lot of work.
    monkeypatch.undo()
    slow = re.sub(rb"(-> scrypt \S+) \d+", rb"\1 40", content, count=1)
    with pytest.raises(vault.pyrage.DecryptError, match=r"^Excessive work"):
        vault.pyrage.passphrase.decrypt(slow, PASSWORD)


def test_generated_passwords():
    first, second = vault.generate_password(), vault.generate_password()
    assert first != second
    assert len(first.split(" ")) == 6
    assert vault.password_problem(first) == ""


def test_vault_update_and_merge():
    old = {"A": Entry("1", "p", "t0"), "B": Entry("2", "", "t0")}
    new = vault.update(old, {"A": "1", "B": "3", "C": "4"}, {"C": "q"})
    assert new["A"] is old["A"]
    assert new["B"].value == "3" and new["B"].changed != "t0"
    assert new["C"].purpose == "q"
    said = []
    choose = secretcli.choose_entry(lambda prompt: "r", said.append)
    merged = vault.merge(old, {"B": Entry("SECRET-9"), "D": Entry("5")}, choose)
    assert {n: e.value for n, e in merged.items()} == {"A": "1", "B": "SECRET-9", "D": "5"}
    assert "SECRET-9" not in "".join(said)


def prompts(*answers):
    left = list(answers)

    def ask(prompt):
        return left.pop(0)

    ask.left = left
    return ask


def test_backup_and_restore_on_a_new_machine(mac, tmp_path):
    store, said = Store.open(mac), []
    ask = prompts("short", PASSWORD, "different", PASSWORD, PASSWORD)
    values = {"A": "VALUE-A", "B": "VALUE-B"}
    answers = prompts("y", "n", "n", "n")  # each refusal offers a generated passphrase again
    assert secretcli.backup(store, values, {"A": "use"}, ask, answers, said.append)
    file = secretcli.vault_file(store)
    before = file.read_bytes()
    assert secretcli.backup(store, values, {}, prompts(PASSWORD), prompts(), said.append)
    assert file.read_bytes() == before

    write(store.portable / "base/claude/x.md", "${aisync:secret:A} ${aisync:secret:NEW}")
    write(store.portable / "base/claude/y.md", "${aisync:secret:A} ${aisync:secret:LATER}")
    secrets = SecretStore(tmp_path / "new", Memory())
    ask = prompts("wrong password here", PASSWORD, "", "TYPED")
    assert secretcli.fill(store, secrets, ask, said.append) == ["LATER"]
    assert secrets.all() == {"A": "VALUE-A", "NEW": "TYPED"}
    text = "\n".join(said)
    assert "aisync secrets fill" in text and "base/claude/y.md" in text
    for value in ("VALUE-A", "VALUE-B", "TYPED", PASSWORD):
        assert value not in text
    secretcli.show(store, secrets, said.append)
    assert "LATER  [MISSING]" in "\n".join(said)


def test_three_wrong_passwords_lead_to_the_prompts(mac, tmp_path):
    store = Store.open(mac)
    vault.save(secretcli.vault_file(store), {"A": Entry("1")}, PASSWORD)
    before = secretcli.vault_file(store).read_bytes()
    write(store.portable / "base/x", "${aisync:secret:A}")
    secrets = SecretStore(tmp_path / "new")
    ask = prompts("no", "no", "no", "TYPED")
    assert secretcli.fill(store, secrets, ask, lambda text: None) == []
    assert secrets.get("A") == "TYPED"
    assert secretcli.vault_file(store).read_bytes() == before


def test_password_change(mac):
    store, said = Store.open(mac), []
    file = secretcli.vault_file(store)
    vault.save(file, {"A": Entry("1")}, PASSWORD)
    new = "another invented password"
    secretcli.change_password(store, prompts(PASSWORD, new, new), prompts("n"), said.append)
    assert vault.unseal(file.read_bytes(), new) == {"A": Entry("1")}
    with pytest.raises(WrongPassword):
        vault.unseal(file.read_bytes(), PASSWORD)
    assert "git history" in said[-1]


def test_a_new_vault_replaces_one_with_a_lost_password(mac):
    store, said = Store.open(mac), []
    file = secretcli.vault_file(store)
    vault.save(file, {"OLD": Entry("VALUE-1")}, PASSWORD + "lost")
    old = file.read_bytes()
    values = {"A": "VALUE-2"}
    options = {"say": said.append, "fresh": True}
    assert not secretcli.backup(store, values, {}, prompts(), prompts(""), **options)
    assert file.read_bytes() == old
    ask = prompts(PASSWORD, PASSWORD)
    assert secretcli.backup(store, values, {}, ask, prompts("y", "n"), **options)
    assert vault.unseal(file.read_bytes(), PASSWORD)["A"].value == "VALUE-2"
    assert "only in the old vault is then lost" in "".join(said)
    assert "VALUE-" not in "".join(said)


def test_no_vault_without_consent(mac):
    store = Store.open(mac)
    assert not secretcli.backup(store, {"A": "1"}, {}, prompts(), prompts(""), lambda t: None)
    assert not secretcli.vault_file(store).exists()


@pytest.mark.parametrize("action", ["fill", "backup", "change-password"])
def test_commands_need_a_terminal(mac, monkeypatch, capsys, action):
    monkeypatch.setattr(Machine, "current", lambda: mac)
    monkeypatch.setenv("AISYNC_PASSWORD", PASSWORD)
    assert cli.main(["secrets", action]) == 2
    assert "terminal" in capsys.readouterr().err
    with pytest.raises(NoTerminal):
        secretcli.hidden("x")
