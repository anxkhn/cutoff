"""Materialize the fixture home: copy ``home/`` to a temp dir and replace ``{{name}}``
placeholders with deterministic fake secrets in the right format.

Fake values are generated at test time so no token-shaped strings live in the repo."""

from __future__ import annotations

import base64
import hashlib
import random
import re
import shutil
import string
from pathlib import Path

HERE = Path(__file__).parent
TEMPLATE = HERE / "home"
_PH = re.compile(r"\{\{([a-z0-9_]+(?::\d+)?|HOME)\}\}")
ALNUM = string.ascii_letters + string.digits
URLSAFE = ALNUM + "_-"


def _rng(name: str) -> random.Random:
    return random.Random(int(hashlib.sha256(name.encode()).hexdigest()[:16], 16))


def _s(r: random.Random, n: int, alphabet: str = ALNUM) -> str:
    return "".join(r.choice(alphabet) for _ in range(n))


def _openssh_key(r: random.Random) -> str:
    blob = (
        b"openssh-key-v1\0"
        + (4).to_bytes(4, "big")
        + b"none"
        + bytes(r.randrange(256) for _ in range(180))
    )
    body = base64.b64encode(blob).decode()
    lines = [body[i : i + 70] for i in range(0, len(body), 70)]
    return (
        "-----BEGIN OPENSSH PRIVATE KEY-----\n"
        + "\n".join(lines)
        + "\n-----END OPENSSH PRIVATE KEY-----"
    )


GENERATORS = {
    "github_oauth": lambda r: "gho_" + _s(r, 36),
    "github_pat_classic": lambda r: "ghp_" + _s(r, 36),
    "github_pat_fine": lambda r: "github_pat_" + _s(r, 22) + "_" + _s(r, 59),
    "telegram": lambda r: str(r.randrange(10**9, 10**10)) + ":" + _s(r, 35, URLSAFE),
    "zai": lambda r: _s(r, 32, "0123456789abcdef") + "." + _s(r, 16),
    "generic": lambda r: _s(r, 40),
    "jwt": lambda r: (
        "eyJ" + _s(r, 30, URLSAFE) + "." + _s(r, 120, URLSAFE) + "." + _s(r, 43, URLSAFE)
    ),
    "anthropic_oauth": lambda r: "sk-ant-oat01-" + _s(r, 95, URLSAFE),
    "anthropic_api_key": lambda r: "sk-ant-api03-" + _s(r, 95, URLSAFE),
    "openai_project_key": lambda r: "sk-proj-" + _s(r, 64, URLSAFE),
    "slack_bot": lambda r: (
        f"xoxb-{r.randrange(10**11, 10**12)}-{r.randrange(10**11, 10**12)}-{_s(r, 24)}"
    ),
    "context7": lambda r: (
        "ctx7sk-" + "-".join(_s(r, n, "0123456789abcdef") for n in (8, 4, 4, 4, 12))
    ),
    "firecrawl": lambda r: "fc-" + _s(r, 32, "0123456789abcdef"),
    "npm": lambda r: "npm_" + _s(r, 36),
    "aws_akid": lambda r: "AKIA" + _s(r, 16, string.ascii_uppercase + string.digits),
    "aws_secret": lambda r: _s(r, 40, ALNUM + "/+"),
    "aws_session": lambda r: _s(r, 220, ALNUM + "/+"),
    "google_access": lambda r: "ya29." + _s(r, 100, URLSAFE),
    "google_refresh": lambda r: "1//0" + _s(r, 60, URLSAFE),
    "b64blob": lambda r: (
        _s(r, 40, ALNUM)
        + "+1//0"
        + _s(r, 60, ALNUM)
        + "/AKIA"
        + _s(r, 16, string.ascii_uppercase)
        + "+"
        + _s(r, 30)
    ),
    "ssh_key": _openssh_key,
}


def fake(name: str) -> str:
    kind = name.split(":")[0]
    from cutoff.secrets import looks_fake

    for attempt in range(50):
        v = GENERATORS[kind](_rng(f"{name}#{attempt}"))
        if not looks_fake(v):
            return v
    raise RuntimeError(f"could not generate {name}")


def materialize(dest: Path) -> dict[str, str]:
    """Copy the template home to ``dest`` and return {placeholder: raw value}."""
    shutil.copytree(TEMPLATE, dest, dirs_exist_ok=True)
    values: dict[str, str] = {"HOME": str(dest)}
    for p in sorted(dest.rglob("*")):
        if not p.is_file():
            continue
        text = p.read_text()
        if "{{" not in text:
            continue

        def sub(m: re.Match[str]) -> str:
            key = m.group(1)
            if key not in values:
                values[key] = fake(key)
            return values[key]

        p.write_text(_PH.sub(sub, text))
    (dest / ".ssh").chmod(0o700)
    return values
