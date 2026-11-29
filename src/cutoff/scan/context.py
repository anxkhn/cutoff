"""Scan state shared by every detector: where to look, how to read safely, and how to
turn a raw secret into a Finding without it ever leaving memory."""

from __future__ import annotations

import os
import re
import time
from collections.abc import Mapping
from dataclasses import dataclass, field
from fnmatch import fnmatchcase
from pathlib import Path
from typing import Any

from cutoff import secrets as sec
from cutoff.models import Category, Finding, Secret, SecretRef, SecretValue, Severity
from cutoff.scan import ScanLimits, parsers

MAX_CONFIG_BYTES = ScanLimits.max_config_bytes

_CRITICAL_KINDS = {
    "github_pat_fine",
    "github_pat_classic",
    "github_oauth",
    "github_user_to_server",
    "github_installation",
    "github_refresh",
    "anthropic_admin_key",
    "openai_admin_key",
    "aws_access_key_id",
    "aws_secret_access_key",
    "aws_session_token",
    "stripe_secret_key",
    "slack_user",
    "gitlab_pat",
}
_MEDIUM_KINDS = {"generic_secret"}

PROVIDER_RISKS = {
    "github": "act as the GitHub user: read and push code, open PRs, run Actions, read org data",
    "anthropic": "spend on the Anthropic account and read its usage",
    "openai": "spend on the OpenAI account",
    "xai": "spend on the xAI account",
    "zai": "spend on the Z.ai coding plan",
    "google": "call Google APIs as the account owner",
    "slack": "read and post Slack messages as the token owner",
    "telegram": "impersonate the bot: read incoming messages and message every chat it is in",
    "aws": "act in the AWS account with the key's IAM permissions",
    "openrouter": "spend on the OpenRouter account",
    "stripe": "move money and read customer data in Stripe",
    "npm": "publish packages as the npm user",
    "docker": "push images to the registry",
    "huggingface": "read and write Hugging Face repos",
    "perplexity": "spend on the Perplexity account",
    "context7": "use the Context7 account quota",
    "firecrawl": "spend Firecrawl credits",
    "browserbase": "run cloud browsers on the Browserbase account",
    "ssh": "log in to every host that trusts this key",
    "opencode": "drive the OpenCode server (run any tool it exposes)",
    "hermes": "log in to the Hermes dashboard or edge",
}


def default_severity(kind: str, provider: str) -> Severity:
    if kind in _CRITICAL_KINDS:
        return Severity.CRITICAL
    if kind in _MEDIUM_KINDS and provider in {"generic"}:
        return Severity.MEDIUM
    if kind in _MEDIUM_KINDS:
        return Severity.HIGH if provider in {"opencode", "hermes"} else Severity.MEDIUM
    return Severity.HIGH


def kind_label(kind: str) -> str:
    if kind in sec.KIND_LABELS:
        return sec.KIND_LABELS[kind]
    prov, _, rest = kind.partition("_")
    return f"{prov.capitalize()} {rest.replace('_', ' ')}".strip()


_REVOCABLE_CACHE: dict[tuple[str, str], bool] = {}


def is_revocable(secret: Secret) -> bool:
    key = (secret.provider, secret.kind)
    if key in _REVOCABLE_CACHE:
        return _REVOCABLE_CACHE[key]
    try:
        from cutoff.providers import can_auto_revoke

        ok = bool(can_auto_revoke(secret))
    except Exception:
        ok = False
    _REVOCABLE_CACHE[key] = ok
    return ok


_LONG_TOKEN = re.compile(r"[A-Za-z0-9_\-+=.]{20,}")


@dataclass
class ScanContext:
    home: Path
    env: Mapping[str, str]
    real_home: bool
    deep: bool = False
    deep_deadline: float | None = None
    projects: list[Path] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    deep_stats: list[dict[str, Any]] = field(default_factory=list)
    raws: set[str] = field(default_factory=set)
    limits: ScanLimits = field(default_factory=ScanLimits)
    skipped: list[dict[str, Any]] = field(default_factory=list)
    agent: str = "host"  # detector currently running; owns findings about unreadable files
    always_deadline: float | None = None
    _roots: list[Path] | None = field(default=None, repr=False)
    _vetted: set[str] = field(default_factory=set, repr=False)
    _noted: set[tuple[str, str]] = field(default_factory=set, repr=False)

    # locations -----------------------------------------------------------------

    def _env_dir(self, var: str, default: Path) -> Path:
        v = self.env.get(var)
        return Path(v).expanduser() if v else default

    def xdg_config(self) -> Path:
        return self._env_dir("XDG_CONFIG_HOME", self.home / ".config")

    def xdg_data(self) -> Path:
        return self._env_dir("XDG_DATA_HOME", self.home / ".local" / "share")

    def xdg_state(self) -> Path:
        return self._env_dir("XDG_STATE_HOME", self.home / ".local" / "state")

    def hermes_home(self) -> Path:
        return self._env_dir("HERMES_HOME", self.home / ".hermes")

    def copilot_home(self) -> Path:
        return self._env_dir("COPILOT_HOME", self.home / ".copilot")

    def codex_home(self) -> Path:
        return self._env_dir("CODEX_HOME", self.home / ".codex")

    def claude_home(self) -> Path:
        return self._env_dir("CLAUDE_CONFIG_DIR", self.home / ".claude")

    def display(self, path: str | Path) -> str:
        p = str(path)
        h = str(self.home)
        if p == h:
            return "~"
        if p.startswith(h.rstrip("/") + "/"):
            return "~/" + p[len(h.rstrip("/")) + 1 :]
        return p

    # reading -------------------------------------------------------------------

    def roots(self) -> list[Path]:
        """Resolved directories the scan may read: the home, ``--project`` dirs and, when
        the environment is honored, the agent directories it points at."""
        if self._roots is None:
            roots = [self.home, *self.projects]
            if self.real_home:
                roots += [
                    self.xdg_config(),
                    self.xdg_data(),
                    self.xdg_state(),
                    self.hermes_home(),
                    self.copilot_home(),
                    self.codex_home(),
                    self.claude_home(),
                ]
                for var in ("GH_CONFIG_DIR", "OPENCODE_CONFIG"):
                    if self.env.get(var):
                        roots.append(Path(self.env[var]).expanduser())
            out: list[Path] = []
            for r in roots:
                try:
                    rr = r.resolve()
                except (OSError, RuntimeError):
                    continue
                if rr not in out:
                    out.append(rr)
            self._roots = out
        return self._roots

    def allowed(self, path: Path) -> bool:
        """Never follow a symlink out of the scanned tree into some other home."""
        try:
            real = path.resolve()
        except (OSError, RuntimeError):
            return False
        return any(real == r or r in real.parents for r in self.roots())

    def is_file(self, path: Path) -> bool:
        if str(path) in self._vetted:
            return True
        try:
            return path.is_file() and self.allowed(path)
        except OSError:
            return False

    def is_dir(self, path: Path) -> bool:
        try:
            return path.is_dir() and self.allowed(path)
        except OSError:
            return False

    def read_text(self, path: Path, limit: int | None = None) -> str | None:
        """Read a regular file inside the scanned tree. Never blocks on FIFOs or devices.
        Files over the config limit are reported and only token-scanned."""
        limit = self.limits.max_config_bytes if limit is None else limit
        if not self.is_file(path):
            return None
        try:
            size = path.stat().st_size
        except OSError:
            return None
        if size > limit:
            self._oversized(path, size, limit)
            return None
        try:
            data = sec.read_file_bounded(path, limit=limit)
        except sec.RefError:
            return None
        return data.decode("utf-8", errors="replace")

    def _oversized(self, path: Path, size: int, limit: int) -> None:
        if not self.note(
            str(path),
            "size",
            f"Skipped {path.name}: {human_size(size)} is over the {human_size(limit)} read limit",
            path,
            f"{size} bytes; scanned for known token formats only (raise the limit with "
            "--max-config-mb)",
        ):
            return
        from cutoff.scan import deep

        res = deep.scan_file(path, time.monotonic() + 10.0)
        for h in sorted(res.hits.values(), key=lambda h: h.first_offset)[:100]:
            self.credential(
                self.agent,
                h.raw,
                h.kind,
                h.provider,
                path,
                "file_text",
                f"byte:{h.first_offset}:{len(h.raw.encode())}",
                title=f"{kind_label(h.kind)} in oversized {path.name}",
            )

    def load(self, path: Path, fmt: str) -> Any:
        text = self.read_text(path)
        if text is None:
            return None
        try:
            return parsers.load_structured(text, fmt)
        except Exception:
            self.add(
                Finding(
                    agent="host",
                    category=Category.PERMISSION,
                    severity=Severity.INFO,
                    title=f"Could not parse {path.name}",
                    source_path=str(path),
                    detail=f"{fmt} parse error; file skipped",
                )
            )
            return None

    def files(self, root: Path, pattern: str = "**/*", limit: int | None = None) -> list[Path]:
        """Regular files under ``root`` matching a glob (``**/x``, ``*``, ``a/*.json``).

        Walks with ``os.scandir`` without following symlinked directories out of the
        scanned tree or into loops. When more than ``limit`` files match, the newest are
        kept and an INFO finding says how many were not scanned."""
        limit = self.limits.max_files if limit is None else limit
        if not self.is_dir(root):
            return []
        segs = [s for s in pattern.split("/") if s]
        recursive = bool(segs) and segs[0] == "**"
        name_pat = segs[-1] if segs else "*"
        dir_pats = [] if recursive else segs[:-1]
        found: list[tuple[str, os.DirEntry[str]]] = []
        visited = 0
        walk_capped = False
        seen_dirs: set[tuple[int, int]] = set()
        try:
            st = root.stat()
            seen_dirs.add((st.st_dev, st.st_ino))
        except OSError:
            return []
        stack: list[tuple[str, int]] = [(str(root), 0)]
        while stack and not walk_capped:
            d, depth = stack.pop()
            try:
                it = os.scandir(d)
            except OSError:
                continue
            with it:
                for e in it:
                    visited += 1
                    if visited > self.limits.max_walk_entries:
                        walk_capped = True
                        break
                    try:
                        if e.is_dir():
                            if recursive or depth < len(dir_pats):
                                if not recursive and not fnmatchcase(e.name, dir_pats[depth]):
                                    continue
                                if e.is_symlink() and not self.allowed(Path(e.path)):
                                    continue
                                st = e.stat()
                                key = (st.st_dev, st.st_ino)
                                if key not in seen_dirs:
                                    seen_dirs.add(key)
                                    stack.append((e.path, depth + 1))
                            continue
                        if not (recursive or depth == len(dir_pats)):
                            continue
                        if not fnmatchcase(e.name, name_pat) or not e.is_file():
                            continue
                        if e.is_symlink() and not self.allowed(Path(e.path)):
                            continue
                    except OSError:
                        continue
                    found.append((e.path, e))
        if walk_capped:
            self.note(
                f"{root}|{pattern}",
                "walk",
                f"Stopped listing {self.display(root)} after "
                f"{self.limits.max_walk_entries} entries",
                root,
                f"pattern {pattern}; files past this point were not scanned",
            )
        if len(found) > limit:

            def mtime(item: tuple[str, os.DirEntry[str]]) -> float:
                try:
                    return item[1].stat().st_mtime
                except OSError:
                    return 0.0

            found.sort(key=mtime, reverse=True)
            self.note(
                f"{root}|{pattern}",
                "limit",
                f"{len(found) - limit} files under {self.display(root)} not scanned "
                f"(limit {limit})",
                root,
                f"{len(found)} files match {pattern}; the newest {limit} were scanned. "
                "Raise the limit with --max-files.",
            )
            found = found[:limit]
        out = sorted(Path(p) for p, _ in found)
        self._vetted.update(p for p, _ in found)
        return out

    def note(self, key: str, what: str, title: str, path: Path, detail: str) -> bool:
        """Record that a cap left something out: one INFO finding plus a meta entry.
        Returns False when the same thing was already noted."""
        if (key, what) in self._noted:
            return False
        self._noted.add((key, what))
        self.skipped.append({"agent": self.agent, "path": self.display(path), "what": title})
        self.add(
            Finding(
                agent=self.agent,
                category=Category.PERMISSION,
                severity=Severity.INFO,
                title=title,
                source_path=str(path),
                locator=f"skipped:{what}",
                detail=detail,
            )
        )
        return True

    # findings ------------------------------------------------------------------

    def add(self, finding: Finding) -> Finding:
        self.findings.append(finding)
        return finding

    def credential(
        self,
        agent: str,
        raw: str,
        kind: str,
        provider: str,
        path: Path | None,
        ref_kind: str,
        locator: str | None,
        title: str | None = None,
        severity: Severity | None = None,
        risks: list[str] | None = None,
        detail: str | None = None,
        category: Category = Category.CREDENTIAL,
        value: str | None = None,
    ) -> Finding:
        """``value`` overrides what SecretValue holds (e.g. AKID:SECRET for AWS) while the
        fingerprint and preview stay those of ``raw``."""
        secret = Secret.from_raw(raw, kind, provider)
        self.raws.add(raw)
        if value is not None and value != raw:
            secret.value = SecretValue(value)
            self.raws.add(value)
        where = path.name if path else (locator or "environment")
        f = Finding(
            agent=agent,
            category=category,
            severity=severity or default_severity(kind, provider),
            title=title or f"{kind_label(kind)} in {where}",
            source_path=str(path) if path else f"env:{locator}",
            locator=locator,
            secret=secret,
            secret_ref=SecretRef(kind=ref_kind, path=str(path) if path else None, locator=locator),
            risks=risks if risks is not None else _risks(provider),
            detail=detail,
        )
        f.revocable = is_revocable(secret)
        return self.add(f)

    def scan_tree(
        self,
        agent: str,
        obj: Any,
        path: Path,
        fmt: str,
        title: str | None = None,
        prefix: list[str | int] | None = None,
        skip: set[str] | None = None,
        severity: Severity | None = None,
        provider_hint: str | None = None,
    ) -> list[Finding]:
        """Classify every string leaf of a parsed JSON/YAML/TOML document.
        ``provider_hint`` (e.g. "openai") helps classify files whose keys do not name the
        provider; it only affects classification, not the locator."""
        out = []
        presigned: list[str] = []
        for segs, value in parsers.walk_strings(obj, list(prefix or [])):
            if skip and segs and str(segs[0]) in skip:
                continue
            hint = parsers.format_path(segs)
            chint = f"{provider_hint}.{hint}" if provider_hint else hint
            found = sec.extract_secrets(value, chint)
            for i, ex in enumerate(found):
                locator = hint if ex.raw == value.strip() else f"{hint}#{i}"
                t = f"{title}: {kind_label(ex.kind)}" if title else None
                out.append(
                    self.credential(
                        agent,
                        ex.raw,
                        ex.kind,
                        ex.provider,
                        path,
                        f"file_{fmt}",
                        locator,
                        t,
                        severity=severity,
                    )
                )
            if "AKIA" in value or "ASIA" in value:
                presigned.extend(k for k, _ in sec.find_presigned(value))
        if presigned:
            self.presigned(agent, path, list(dict.fromkeys(presigned)), "config")
        return out

    def presigned(self, agent: str, path: Path, key_ids: list[str], label: str) -> Finding:
        """AWS key ids from presigned URLs (``X-Amz-Credential=``): a third party's key id
        next to a signature, not a usable credential. One INFO finding per file, never
        revocable and not counted as a credential."""
        shown = ", ".join(
            f"{s.preview} fp {s.fingerprint}"
            for s in (Secret.from_raw(k, "aws_access_key_id", "aws") for k in key_ids[:5])
        )
        return self.add(
            Finding(
                agent=agent,
                category=Category.TRANSCRIPT,
                severity=Severity.INFO,
                title=f"{len(key_ids)} AWS key id(s) in presigned URLs in {label} {path.name}",
                source_path=str(path),
                locator="presigned-urls",
                detail=f"{shown}{' ...' if len(key_ids) > 5 else ''}; presigned links carry "
                "the signer's key id but not its secret, so they are not credentials",
            )
        )

    def scan_env_file(
        self, agent: str, path: Path, title: str | None = None, severity: Severity | None = None
    ) -> list[Finding]:
        text = self.read_text(path)
        if text is None:
            return []
        values: dict[str, str] = {}
        for k, v, _ in parsers.parse_env(text):
            values[k] = v
        out = []
        for k, v in values.items():
            for i, ex in enumerate(sec.extract_secrets(v, k)):
                locator = k if ex.raw == v.strip() else f"{k}#{i}"
                t = f"{title or kind_label(ex.kind)} ({k})"
                combined = None
                if ex.kind == "aws_access_key_id" and locator == k:
                    names = aws_partner_names(k, values)
                    if len(names) > 1:
                        locator = "+".join(names)
                        combined = ":".join(values[n] for n in names)
                out.append(
                    self.credential(
                        agent,
                        ex.raw,
                        ex.kind,
                        ex.provider,
                        path,
                        "file_env",
                        locator,
                        t,
                        severity=severity,
                        value=combined,
                    )
                )
        return out

    def redact(self, text: str) -> str:
        """Make a config string safe to print: known secrets become previews, long
        random-looking tokens and URL query strings are masked."""
        for raw in sorted(self.raws, key=len, reverse=True):
            if raw and raw in text:
                text = text.replace(raw, Secret.from_raw(raw, "", "").preview)
        for ex in sec.extract_secrets(text):
            text = text.replace(ex.raw, Secret.from_raw(ex.raw, "", "").preview)
        text = re.sub(r"\?[^\s\"']+", "?…", text)

        def mask(m: re.Match[str]) -> str:
            tok = m.group(0)
            if "/" in tok or not (any(c.isdigit() for c in tok) and any(c.isalpha() for c in tok)):
                return tok
            return tok[:4] + "…"

        return _LONG_TOKEN.sub(mask, text)

    def deep_time_left(self) -> float:
        if self.deep_deadline is None:
            return 0.0
        return max(0.0, self.deep_deadline - time.monotonic())


def human_size(n: int) -> str:
    if n >= 1 << 20:
        return f"{n / (1 << 20):.1f} MB"
    return f"{max(1, n >> 10)} KB"


def aws_partner_names(key_id_name: str, values: Mapping[str, str]) -> list[str]:
    """[AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY, AWS_SESSION_TOKEN] as present, so the
    ref resolves to AKID:SECRET[:SESSION_TOKEN]. Only the key id when no secret is set."""
    if "ACCESS_KEY_ID" not in key_id_name:
        return [key_id_name]
    secret = key_id_name.replace("ACCESS_KEY_ID", "SECRET_ACCESS_KEY")
    token = key_id_name.replace("ACCESS_KEY_ID", "SESSION_TOKEN")
    if not values.get(secret):
        return [key_id_name]
    return [key_id_name, secret] + ([token] if values.get(token) else [])


def _risks(provider: str) -> list[str]:
    r = PROVIDER_RISKS.get(provider)
    return [r] if r else []


def make_context(
    home: str | Path | None,
    deep: bool,
    deep_timeout: float,
    projects: list[str | Path] | None,
    env: Mapping[str, str] | None = None,
    limits: ScanLimits | None = None,
) -> ScanContext:
    """``home=None`` scans the current user's home with ``os.environ``. An explicit ``home``
    ignores the process environment unless ``env`` is passed, in which case agent dirs
    (``HERMES_HOME``, ``XDG_*``, ``COPILOT_HOME``, ``CODEX_HOME``, ``CLAUDE_CONFIG_DIR``)
    and environment credentials come from that mapping."""
    real = home is None or env is not None
    h = Path(home).expanduser() if home is not None else Path(os.path.expanduser("~"))
    if env is None:
        env = dict(os.environ) if home is None else {}
    return ScanContext(
        home=h.resolve() if h.exists() else h,
        env=dict(env),
        real_home=real,
        deep=deep,
        deep_deadline=(time.monotonic() + deep_timeout) if deep else None,
        projects=[Path(p).expanduser().resolve() for p in (projects or [])],
        limits=limits or ScanLimits(),
    )
