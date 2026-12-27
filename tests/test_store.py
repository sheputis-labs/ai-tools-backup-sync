import os
import tomllib
from dataclasses import replace

import pytest

from aisync.inventory import collect
from aisync.model import Item, SyncClass
from aisync.store import Decision, Profile, Store, StoreError

ITEM = Item("claude", "settings.json", SyncClass.ASK, key=("env", "X"))


def test_decisions_survive_and_go_to_the_right_file(mac):
    store = Store.open(mac)
    store.machine_id, store.markers = "m1", ["Acme Client"]
    store.shared.roles = ["personal"]
    shared = Decision("claude/a", ("k",), "path", "1")
    local = Decision("claude/b", (), "marker", "2")
    store.accept(shared, shared=True)
    store.accept(local, shared=False)
    store.choose(ITEM, SyncClass.SYNC)
    store.choose(replace(ITEM, key=("env", "ACME_URL")), SyncClass.ACCOUNT, "personal")
    store.set_variable("projects", "~/Projects")
    store.set_variable("client_tools", "/opt/acme")
    store.save()

    again = Store.open(mac)
    assert again.accepts(shared) and again.accepts(local)
    assert not again.accepts(replace(shared, evidence="changed"))
    assert again.variables() == {"projects": "~/Projects", "client_tools": "/opt/acme"}
    portable = (store.portable / "aisync.toml").read_text("utf-8")
    assert "acme" not in portable.lower()
    assert tomllib.loads(portable)["format"] == 1
    if os.name != "nt":
        assert (store.folder / "machine.toml").stat().st_mode & 0o077 == 0


def test_choices_apply_and_can_change(mac):
    store = Store.open(mac)
    items = collect(mac)["claude"]
    unknown = next(i for i in items if i.key == ("newKey",))
    store.choose(unknown, SyncClass.SYNC)
    store.choose(unknown, SyncClass.MACHINE)
    found = next(i for i in store.apply(items) if i.key == ("newKey",))
    assert found.cls is SyncClass.MACHINE
    assert store.shared.choices == []


@pytest.mark.parametrize("path", [".credentials.json", ".claude.json"])
def test_credentials_cannot_get_another_class(mac, path):
    store = Store.open(mac)
    item = next(i for i in collect(mac)["claude"] if i.path == path and i.cls == "never")
    with pytest.raises(StoreError, match="credentials"):
        store.choose(item, SyncClass.SYNC)


def test_newer_format_and_broken_files_stop(mac):
    store = Store.open(mac)
    store.save()
    file = store.portable / "aisync.toml"
    for text in ("format = 99\n", "= broken", '[[class]]\nitem = "x"\n'):
        file.write_text(text, encoding="utf-8")
        with pytest.raises(StoreError):
            Store.open(mac)


def test_profile_round_trip(tmp_path):
    profile = Profile("m1", "linux", ("work",), {"claude": "2.1.0"}, ("git", "jq"))
    (tmp_path / "m1.toml").write_bytes(profile.text())
    assert Profile.load(tmp_path / "m1.toml") == profile
