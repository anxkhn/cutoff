from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from cutoff import secrets as sec
from cutoff.models import Severity
from cutoff.scan import parsers
from cutoff.scan.common import transcripts
from cutoff.scan.context import ScanContext, aws_partner_names, kind_label

NAME = "host"
RC_FILES = (".bashrc", ".bash_profile", ".profile", ".zshrc", ".zshenv", ".zprofile", ".envrc")
HISTORY_FILES = (
    ".bash_history",
    ".zsh_history",
    ".python_history",
    ".node_repl_history",
    ".psql_history",
    ".mysql_history",
    ".local/share/fish/fish_history",
)
_AGENT_CONFIG_DIRS = {"opencode", "gh"}
_SECTION = re.compile(r"^\s*\[([^\]]+)\]\s*$")
_INI_KV = re.compile(r"^\s*([A-Za-z0-9_.\-]+)\s*[=:]\s*(.*?)\s*$")
_NETRC_PW = re.compile(r"\b(password|account)\s+(\S+)")
_PEM = re.compile(r"-----BEGIN ([A-Z ]*)PRIVATE KEY-----")


def gh_hosts_path(ctx: ScanContext) -> Path:
    d = ctx.env.get("GH_CONFIG_DIR")
    base = Path(d).expanduser() if d else ctx.xdg_config() / "gh"
    return base / "hosts.yml"


def scan(ctx: ScanContext) -> dict[str, Any]:
    info: dict[str, Any] = {"detected": True, "paths": [ctx.display(ctx.home)]}
    found: list[str] = []

    gh = gh_hosts_path(ctx)
    doc = ctx.load(gh, "yaml") if ctx.is_file(gh) else None
    if isinstance(doc, dict):
        ctx.scan_tree(NAME, doc, gh, "yaml", title="gh CLI login")
        found.append(ctx.display(gh))

    env_files = [ctx.home / ".env", *sorted(ctx.home.glob("*.env"))] if ctx.is_dir(ctx.home) else []
    cfg = ctx.xdg_config()
    if ctx.is_dir(cfg):
        env_files += sorted(cfg.glob("*.env")) + sorted(cfg.glob("*/.env"))
        env_files += [
            p for p in sorted(cfg.glob("*/*.env")) if p.parent.name not in _AGENT_CONFIG_DIRS
        ]
    for proj in ctx.projects:
        env_files += sorted(proj.glob(".env*"))
    for p in dict.fromkeys(env_files):
        if ctx.is_file(p) and not p.name.endswith((".example", ".sample", ".lock")):
            ctx.scan_env_file(NAME, p, title="Env file")
            found.append(ctx.display(p))

    for name in RC_FILES:
        p = ctx.home / name
        if ctx.is_file(p):
            if ctx.scan_env_file(NAME, p, title=f"Exported in {name}"):
                found.append(ctx.display(p))

    npmrc = ctx.home / ".npmrc"
    if ctx.is_file(npmrc):
        ctx.scan_env_file(NAME, npmrc, title="npm registry token")
    for p, label in (
        (ctx.home / ".aws" / "credentials", "AWS credentials file"),
        (ctx.home / ".aws" / "config", "AWS config"),
        (ctx.home / ".pypirc", "PyPI credentials"),
    ):
        _ini(ctx, p, label)
    _netrc(ctx, ctx.home / ".netrc")
    _git_credentials(ctx, ctx.home / ".git-credentials")
    _git_credentials(ctx, cfg / "git" / "credentials")
    _gcloud(ctx, cfg / "gcloud")
    _docker(ctx, ctx.home / ".docker" / "config.json")
    _ssh(ctx, ctx.home / ".ssh")
    if ctx.real_home:
        _process_env(ctx)

    hist = [ctx.home / h for h in HISTORY_FILES]
    info["deep"] = transcripts(ctx, NAME, hist, label="shell history")
    info["config"] = {"files": found}
    return info


def _offset(text: str, idx: int) -> int:
    return len(text[:idx].encode("utf-8"))


def _text_hit(ctx, path, text, idx, raw, kind, provider, title, severity=None):
    ctx.credential(
        NAME,
        raw,
        kind,
        provider,
        path,
        "file_text",
        f"byte:{_offset(text, idx)}:{len(raw.encode('utf-8'))}",
        title=title,
        severity=severity,
    )


def _ini(ctx: ScanContext, path: Path, label: str) -> None:
    text = ctx.read_text(path)
    if text is None:
        return
    section = ""
    pos = 0
    entries: dict[str, dict[str, str]] = {}
    for line in text.splitlines(keepends=True):
        m = _SECTION.match(line)
        if m:
            section = m.group(1).strip()
        else:
            kv = _INI_KV.match(line)
            if kv and kv.group(2):
                key, value = kv.group(1), kv.group(2)
                entries.setdefault(section, {})[key.lower()] = value
                hint = f"{section}.{key}" if section else key
                for ex in sec.extract_secrets(value, hint):
                    idx = pos + line.index(ex.raw)
                    title = f"{label}: {kind_label(ex.kind)} [{section}]"
                    if ex.kind == "aws_access_key_id" and section:
                        continue
                    _text_hit(ctx, path, text, idx, ex.raw, ex.kind, ex.provider, title)
        pos += len(line)
    for section, kv in entries.items():
        akid = kv.get("aws_access_key_id", "")
        if not section or not sec.match_prefix(akid):
            continue
        parts = [akid, kv.get("aws_secret_access_key", ""), kv.get("aws_session_token", "")]
        combined = ":".join(p for p in parts if p) if parts[1] else akid
        ctx.credential(
            NAME,
            akid,
            "aws_access_key_id",
            "aws",
            path,
            "file_aws",
            section,
            title=f"{label}: AWS access key id [{section}]",
            value=combined,
            detail="with secret key" + (" and session token" if parts[2] else "")
            if parts[1]
            else "key id only",
        )


def _netrc(ctx: ScanContext, path: Path) -> None:
    text = ctx.read_text(path)
    if text is None:
        return
    for m in _NETRC_PW.finditer(text):
        raw = m.group(2)
        found = sec.classify(raw, m.group(1)) or (
            ("generic_secret", "generic") if len(raw) >= 6 else None
        )
        if found:
            _text_hit(ctx, path, text, m.start(2), raw, *found, f".netrc {m.group(1)}")


def _git_credentials(ctx: ScanContext, path: Path) -> None:
    text = ctx.read_text(path)
    if text is None:
        return
    pos = 0
    for line in text.splitlines(keepends=True):
        host = line.split("@")[-1].strip().split("/")[0]
        for ex in sec.extract_secrets(line.strip(), "git_credentials"):
            if ex.raw in line:
                _text_hit(
                    ctx,
                    path,
                    text,
                    pos + line.index(ex.raw),
                    ex.raw,
                    ex.kind,
                    ex.provider,
                    f"Git credential for {host}",
                )
        if "@" in line and not sec.extract_secrets(line.strip(), "git_credentials"):
            m = re.match(r"\s*[a-z]+://[^:/@]*:([^@]+)@", line)
            if m:
                _text_hit(
                    ctx,
                    path,
                    text,
                    pos + m.start(1),
                    m.group(1),
                    "generic_secret",
                    sec.provider_from_hint(host) or "generic",
                    f"Git credential for {host}",
                )
        pos += len(line)


def _gcloud(ctx: ScanContext, root: Path) -> None:
    files = [root / "application_default_credentials.json"]
    files += ctx.files(root / "legacy_credentials", "*/*.json")
    for p in files:
        doc = ctx.load(p, "json") if ctx.is_file(p) else None
        if isinstance(doc, dict):
            ctx.scan_tree(NAME, doc, p, "json", title="gcloud credentials")
    for db in ("credentials.db", "access_tokens.db"):
        p = root / db
        if ctx.is_file(p):
            transcripts(ctx, NAME, [p], always=True, label="gcloud token store")


def _docker(ctx: ScanContext, path: Path) -> None:
    doc = ctx.load(path, "json") if ctx.is_file(path) else None
    if not isinstance(doc, dict):
        return
    auths = doc.get("auths") if isinstance(doc.get("auths"), dict) else {}
    for reg, entry in auths.items():
        if not isinstance(entry, dict):
            continue
        for field in ("auth", "identitytoken", "registrytoken"):
            v = entry.get(field)
            if isinstance(v, str) and len(v) >= 8:
                ctx.credential(
                    NAME,
                    v,
                    "docker_registry_auth",
                    "docker",
                    path,
                    "file_json",
                    parsers.format_path(["auths", reg, field]),
                    title=f"Docker registry login for {reg}",
                    severity=Severity.HIGH,
                )


def _ssh(ctx: ScanContext, root: Path) -> None:
    for p in ctx.files(root, "*", limit=200):
        if p.suffix == ".pub" or p.name in {"known_hosts", "authorized_keys", "config"}:
            continue
        text = ctx.read_text(p, limit=64 * 1024)
        if not text:
            continue
        m = _PEM.search(text)
        if not m:
            continue
        encrypted = "ENCRYPTED" in text[:400] or _openssh_encrypted(text)
        raw = text.strip()
        ctx.credential(
            NAME,
            raw,
            "ssh_private_key",
            "ssh",
            p,
            "file_text",
            f"byte:0:{len(raw.encode())}",
            title=f"SSH private key {p.name}"
            + (" (passphrase)" if encrypted else " (no passphrase)"),
            severity=Severity.MEDIUM if encrypted else Severity.HIGH,
        )


def _openssh_encrypted(text: str) -> bool:
    import base64

    if "OPENSSH PRIVATE KEY" not in text:
        return False
    body = "".join(ln for ln in text.splitlines() if ln and not ln.startswith("-----"))
    try:
        blob = base64.b64decode(body[:200] + "=" * (-len(body[:200]) % 4))
    except ValueError:
        return False
    # "openssh-key-v1\0" + uint32 len + ciphername
    off = 15
    if len(blob) < off + 4:
        return False
    n = int.from_bytes(blob[off : off + 4], "big")
    return blob[off + 4 : off + 4 + n] != b"none"


def _process_env(ctx: ScanContext) -> None:
    for k, v in sorted(ctx.env.items()):
        if k.startswith("CUTOFF_") or not v:
            continue
        for ex in sec.extract_secrets(v, k):
            if ex.raw != v.strip():
                continue
            locator, combined = k, None
            if ex.kind == "aws_access_key_id":
                names = aws_partner_names(k, ctx.env)
                locator = "+".join(names)
                combined = ":".join(ctx.env[n] for n in names)
            ctx.credential(
                NAME,
                ex.raw,
                ex.kind,
                ex.provider,
                None,
                "env",
                locator,
                title=f"{kind_label(ex.kind)} in process environment ({k})",
                value=combined,
            )
