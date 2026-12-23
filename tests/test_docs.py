"""The documentation matches the code: what docs/STABILITY.md promises exists, and the links work."""

import re
from pathlib import Path

import pytest

from app import cli
from app.managed_secrets import CREDENTIALS, ENV_TOKENS

ROOT = Path(__file__).resolve().parent.parent
DOCS = ["README.md", "CONTRIBUTING.md", "docs/STABILITY.md", "deploy/README.md"]
STABILITY = (ROOT / "docs" / "STABILITY.md").read_text(encoding="utf-8")


def _section(title: str) -> str:
    return STABILITY.split(f"### {title}\n")[1].split("\n### ")[0]


def test_every_promised_variable_is_used():
    promised = set(re.findall(r"`([A-Z][A-Z0-9_]{4,})`", _section("Variables")))
    assert len(promised) > 25
    files = [*(ROOT / "app").rglob("*.py"), ROOT / "compose.yaml", ROOT / "deploy" / "install.sh"]
    code = "\n".join(f.read_text(encoding="utf-8") for f in files)
    # Read by a pattern (ORIGIN_<server>_IPV4 comes from the inventory; the tokens, from the list of CDNs).
    by_pattern = {"ORIGIN_VPS1_IPV4", *ENV_TOKENS.values()}
    assert not {v for v in promised - by_pattern if not re.search(rf"\b{v}\b", code)}


def test_every_managed_secret_is_documented():
    managed = {c[1] for c in CREDENTIALS.values()} | set(ENV_TOKENS.values())
    guide = (ROOT / "deploy" / "README.md").read_text(encoding="utf-8")
    example = (ROOT / ".env.example").read_text(encoding="utf-8")
    installer = (ROOT / "deploy" / "install.sh").read_text(encoding="utf-8")  # names them if python3 is missing
    for text in (_section("Variables"), guide, example, installer):
        assert not {v for v in managed if v not in text}


def test_every_command_is_promised_and_described():
    # migrate-secrets is a step of the installer, not a command to rely on.
    promised = set(re.findall(r"`([a-z]+(?:-[a-z]+)*)`", _section("Commands")))
    assert promised == set(cli.COMMANDS) - {"migrate-secrets"}
    assert not {c for c in cli.COMMANDS if f"app.cli {c}" not in (cli.__doc__ or "")}


def _anchors(text: str) -> set[str]:
    """The anchors GitHub gives the headings."""
    headings = re.findall(r"^#+ (.+)$", re.sub(r"```.*?```", "", text, flags=re.S), re.M)
    return {re.sub(r"[^\w\- ]", "", h.lower()).strip(" ").replace(" ", "-") for h in headings}


@pytest.mark.parametrize("name", DOCS)
def test_links_between_documents_work(name):
    path = ROOT / name
    broken = []
    for link in re.findall(r"\]\(([^)\s]+)\)", path.read_text(encoding="utf-8")):
        if re.match(r"[a-z]+:", link):
            continue
        file, _, anchor = link.partition("#")
        target = (path.parent / file).resolve() if file else path
        if not target.exists() or (anchor and anchor not in _anchors(target.read_text(encoding="utf-8"))):
            broken.append(link)
    assert not broken
