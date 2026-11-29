"""Scanner robustness: hostile or broken config files must not hang, crash or hide findings."""

from __future__ import annotations

import json
import os
import random
import string
from pathlib import Path

import pytest

from cutoff.models import fingerprint
from cutoff.scan import parsers, scan
from cutoff.secrets import resolve_ref
from tests.test_qa_robust_support import run_py

SEED = 20261128


def _tok(seed: int = SEED) -> str:
    rng = random.Random(seed)
    return "ghp_" + "".join(rng.choice(string.ascii_letters + string.digits) for _ in range(36))


@pytest.fixture
def home(tmp_path):
    h = tmp_path / "home"
    for d in (".config/opencode", ".hermes", ".copilot"):
        (h / d).mkdir(parents=True)
    yield h
    for root, dirs, files in os.walk(h):
        for name in dirs + files:
            p = Path(root) / name
            if not p.is_symlink():
                p.chmod(0o700)


def _hits(report, tok):
    fp = fingerprint(tok)
    return [f for f in report.findings if f.secret and f.secret.fingerprint == fp]


def _scan_subprocess(home: Path, timeout: float):
    return run_py(
        f"from cutoff.scan import scan\nr = scan(home={str(home)!r})\nprint(len(r.findings))\n",
        timeout=timeout,
    )


def test_jsonc_comments_urls_and_trailing_commas(home):
    tok = _tok()
    (home / ".config/opencode/opencode.jsonc").write_text(
        "// top\n{\n"
        '  "$schema": "https://opencode.ai/config.json", // url with //\n'
        '  "x": "a /* not a comment */ b",\n'
        '  "mcp": {"gh": {"type": "remote", "url": "https://h/mcp",\n'
        f'    "headers": {{"Authorization": "Bearer {tok}"}},}},}},\n'
        '  /* block\n comment */ "permission": {"bash": "ask",},\n}\n'
    )
    hits = _hits(scan(home=str(home)), tok)
    assert hits
    for f in hits:
        assert fingerprint(resolve_ref(f.secret_ref).reveal()) == f.secret.fingerprint


def test_strip_jsonc_property_keeps_strings_intact():
    rng = random.Random(SEED)
    alphabet = string.ascii_letters + '/*,"\\ :{}[]\n'
    for _ in range(500):
        doc = {
            "".join(rng.choice(alphabet) for _ in range(rng.randrange(6))): "".join(
                rng.choice(alphabet) for _ in range(rng.randrange(20))
            )
            for _ in range(rng.randrange(1, 5))
        }
        text = json.dumps(doc, indent=rng.choice([None, 2]))
        text = text.replace("\n", " // c\n") + "\n/* end */"
        assert parsers.load_json(text) == doc


def test_jsonc_with_bom_is_parsed(home):
    tok = _tok()
    (home / ".config/opencode/opencode.json").write_text(
        f'\ufeff{{"env": {{"GITHUB_TOKEN": "{tok}"}}}}'
    )
    assert _hits(scan(home=str(home)), tok)


@pytest.mark.parametrize(
    "content",
    [
        b"\x00\xff" * 5000,
        bytes(random.Random(SEED).randbytes(100_000)),
        b"[" * 100_000 + b"]" * 100_000,
        b'{"a": ' * 3000 + b"1" + b"}" * 3000,
        b"",
        b"{",
        b'{"a": NaN, "b": Infinity}',
    ],
)
def test_broken_json_configs_do_not_crash_detectors(home, content):
    (home / ".config/opencode/opencode.json").write_bytes(content)
    (home / ".copilot/config.json").write_bytes(content)
    r = scan(home=str(home))
    assert not [k for k, v in r.agents.items() if v.get("error")], r.agents


@pytest.mark.parametrize(
    "content",
    [
        b"a: [" * 3000 + b"]" * 3000,
        b"\x00\x01\x02",
        b"key: !!python/object/apply:os.system ['true']\n",
        b"a: &a [1]\nb: *a\nc: *nope\n",
        b"\t- bad\n  indentation:\n",
    ],
)
def test_broken_yaml_configs_do_not_crash_detectors(home, content):
    (home / ".hermes/config.yaml").write_bytes(content)
    r = scan(home=str(home))
    assert not [k for k, v in r.agents.items() if v.get("error")], r.agents


def test_yaml_alias_bomb_does_not_hang_scan(home):
    lines = [f'a0: &a0 ["{_tok()}"]']
    lines += [f"a{i}: &a{i} [" + ", ".join([f"*a{i - 1}"] * 9) + "]" for i in range(1, 12)]
    (home / ".hermes/config.yaml").write_text("\n".join(lines) + "\n")
    try:
        _scan_subprocess(home, timeout=5.0)
    except Exception as e:
        raise AssertionError(f"scan did not finish in 5 s: {type(e).__name__}") from e


def test_long_string_value_does_not_hang_scan(home):
    (home / ".config/opencode/opencode.json").write_text(json.dumps({"x": "a" * 60_000}))
    try:
        _scan_subprocess(home, timeout=5.0)
    except Exception as e:
        raise AssertionError(f"scan did not finish in 5 s: {type(e).__name__}") from e


def test_symlink_loops_and_escapes_are_tolerated(home, tmp_path):
    tok = _tok()
    state = home / ".copilot/session-state"
    state.mkdir()
    (state / "loop").symlink_to(state)
    (state / "a" / "b").mkdir(parents=True)
    (state / "a" / "b" / "up").symlink_to(state / "a")
    (state / "s.jsonl").write_text(json.dumps({"t": tok}) + "\n")
    outside = tmp_path / "outside"
    outside.mkdir()
    secret_elsewhere = _tok(SEED + 1)
    (outside / ".env").write_text(f"GITHUB_TOKEN={secret_elsewhere}\n")
    (home / ".hermes/.env").symlink_to(outside / ".env")
    (home / ".config/opencode/opencode.json").symlink_to(home / ".config/opencode/opencode.json")
    r = scan(home=str(home))
    assert len(_hits(r, tok)) == 1
    assert not _hits(r, secret_elsewhere)
    assert not [k for k, v in r.agents.items() if v.get("error")]


def test_unreadable_files_and_dirs_are_skipped(home):
    if os.geteuid() == 0:
        pytest.skip("root reads everything")
    tok = _tok()
    (home / ".hermes/.env").write_text(f"GITHUB_TOKEN={tok}\n")
    (home / ".hermes/.env").chmod(0)
    (home / ".copilot/config.json").write_text("{}")
    (home / ".copilot").chmod(0o300)
    r = scan(home=str(home))
    assert not [k for k, v in r.agents.items() if v.get("error")]


def test_fifo_and_device_like_files_do_not_block(home):
    os.mkfifo(home / ".config/opencode/opencode.json")
    os.mkfifo(home / ".hermes/.env")
    _scan_subprocess(home, timeout=8.0)


def test_binary_env_file_still_yields_the_token(home):
    tok = _tok()
    (home / ".hermes/.env").write_bytes(
        b"\xff\xfe\x00junk\nGITHUB_TOKEN=" + tok.encode() + b"\n\x00\x01"
    )
    hits = _hits(scan(home=str(home)), tok)
    assert hits
    assert fingerprint(resolve_ref(hits[0].secret_ref).reveal()) == fingerprint(tok)


def test_oversized_config_is_reported(home):
    tok = _tok()
    big = {"pad": "x " * 3_000_000, "env": {"GITHUB_TOKEN": tok}}
    (home / ".config/opencode/opencode.json").write_text(json.dumps(big))
    r = scan(home=str(home))
    assert _hits(r, tok) or any("opencode.json" in (f.source_path or "") for f in r.findings)
