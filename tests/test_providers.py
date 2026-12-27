"""docs/providers.md must describe the current rules."""

import importlib.util
from importlib.resources import files
from pathlib import Path

ROOT = Path(__file__).parent.parent


def test_providers_document_is_current():
    script = ROOT / "scripts" / "update_providers.py"
    spec = importlib.util.spec_from_file_location("update_providers", script)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    document = (ROOT / "docs" / "providers.md").read_text("utf-8")
    for adapter in (files("aisync") / "adapters").iterdir():
        if adapter.name.endswith(".toml"):
            assert f"<!-- rules:{adapter.name[:-5]} -->" in document
    assert module.updated(document) == document, "run: uv run python scripts/update_providers.py"
