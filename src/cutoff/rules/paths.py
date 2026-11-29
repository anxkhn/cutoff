"""Path classification for the gate rules: temp dirs, regenerable build output, ~/.ssh and
the files that hold Cutoff's own hooks."""

from __future__ import annotations

import fnmatch
import os
import posixpath
import re

TEMP_PREFIXES = ("/tmp/", "/var/tmp/", "/private/tmp/", "/private/var/folders/", "/dev/shm/")
TEMP_VAR_NAMES = ("TMPDIR", "TMP", "TEMP", "RUNNER_TEMP")
_TEMP_VAR = re.compile(
    r"\$(?:\{(%s)(?:[:]?[-=?+][^}]*)?\}|(%s)\b)" % (("|".join(TEMP_VAR_NAMES),) * 2)
)
_MKTEMP = re.compile(r"(?:\$\(|`)\s*mktemp\b")
_TEMP_ROOT = "/__cutoff_tmp__"

# Directory names that hold generated output a build or install recreates.
REGENERABLE = (
    "node_modules",
    "bower_components",
    "build",
    "dist",
    "out",
    "target",
    ".next",
    ".nuxt",
    ".svelte-kit",
    ".turbo",
    ".parcel-cache",
    ".vite",
    ".cache",
    ".angular",
    ".expo",
    ".docusaurus",
    ".serverless",
    ".wrangler",
    ".dart_tool",
    ".gradle",
    "DerivedData",
    "storybook-static",
    "_site",
    ".jekyll-cache",
    "coverage",
    ".coverage",
    "htmlcov",
    ".nyc_output",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    ".hypothesis",
    ".tox",
    ".nox",
    ".venv",
    "venv",
    ".eggs",
    "*.egg-info",
    "*.pyc",
    "tmp",
    ".tmp",
    "temp",
    "obj",
)

SSH_RE = re.compile(r"(?:^|/)\.ssh(?:/|$)", re.I)

# Files whose edit or removal switches Cutoff off for the agent that makes it.
TAMPER_RE = re.compile(
    # OpenCode: project config dir, global plugins, config files, plugin deps
    r"(?:^|/)\.opencode(?:/|$)"
    r"|(?:^|/)opencode/plugins?(?:/|$)"
    r"|(?:^|/)opencode/package\.json$"
    r"|(?:^|/)opencode\.jsonc?$"
    # Hermes
    r"|(?:^|/)\.hermes/(?:config\.ya?ml$|hooks(?:/|$)|agent-hooks(?:/|$))"
    r"|(?:^|/)shell-hooks-allowlist\.json$"
    # Copilot
    r"|(?:^|/)\.copilot/hooks(?:/|$)"
    r"|(?:^|/)\.github/hooks(?:/|$)"
    # Claude Code
    r"|(?:^|/)\.claude/settings[^/]*\.json$"
    r"|(?:^|/)\.claude/hooks(?:/|$)"
    # Codex
    r"|(?:^|/)\.codex/hooks(?:\.json)?(?:/|$)"
    # Cutoff state: home, halt files, database
    r"|(?:^|/)\.cutoff(?:/|$)"
    r"|\$\{?CUTOFF_HOME\b"
    r"|(?:^|/)halted\.d(?:/|$)"
    r"|(?:^|/)cutoff\.db(?:-wal|-shm|-journal)?$",
    re.I,
)


def _norm(p: str) -> str:
    p = re.sub(r"^/{2,}", "/", p)
    return posixpath.normpath(p) if p else p


def is_temp(path: str, temp_vars: frozenset[str] | set[str] = frozenset()) -> bool:
    """True when ``path`` stays inside a temp directory after ``..`` is resolved."""
    p = path.strip()
    if not p:
        return False
    root = None
    m = _TEMP_VAR.match(p)
    if m:
        root, rest = _TEMP_ROOT, p[m.end() :]
    elif _MKTEMP.match(p):
        end = p.find(")") if p.startswith("$(") else p.find("`", 1)
        root, rest = _TEMP_ROOT, p[end + 1 :] if end > 0 else ""
    else:
        for name in temp_vars:
            for form in (f"${{{name}}}", f"${name}"):
                if p.startswith(form) and not re.match(r"\w", p[len(form) : len(form) + 1]):
                    root, rest = _TEMP_ROOT, p[len(form) :]
                    break
            if root:
                break
    if root is not None:
        if rest and not rest.startswith("/"):
            return False
        norm = _norm(root + rest)
        return norm == root or norm.startswith(root + "/")
    if not p.startswith("/"):
        return False
    norm = _norm(p)
    return any(norm.startswith(t) for t in TEMP_PREFIXES)


def is_regenerable(path: str) -> bool:
    """True for build output and dependency dirs such as ``./build`` or ``node_modules``."""
    p = path.strip().rstrip("/")
    if p.endswith("/*"):
        p = p[:-2].rstrip("/")
    if not p or ".." in p.split("/") or is_critical(p):
        return False
    last = p.rsplit("/", 1)[-1]
    if not last or last in (".", "*", "~") or last.startswith("$"):
        return False
    return any(fnmatch.fnmatchcase(last, pat) for pat in REGENERABLE)


_TOP_LEVEL = re.compile(r"/[^/]*|(?:~|\$\{?HOME\}?)(?:/[^/]*)?|/(?:home|Users)/[^/]+(?:/\*)?")


def is_critical(path: str) -> bool:
    """Root, a top-level dir, a home dir, or everything in the current dir."""
    p = path.strip()
    if p in (".", "./", "*", "./*", ".*", "..", "../"):
        return True
    n = _norm(p) if p.startswith("/") else p.rstrip("/")
    return n in ("", "/") or bool(_TOP_LEVEL.fullmatch(n))


def join(cwd: str | None, path: str) -> str:
    if cwd and not path.startswith(("/", "~", "$")):
        return cwd.rstrip("/") + "/" + path
    return path


def is_ssh(path: str) -> bool:
    return bool(SSH_RE.search(_norm_keep_home(path)))


def is_tamper(path: str) -> bool:
    p = _norm_keep_home(path)
    if TAMPER_RE.search(p):
        return True
    home = os.environ.get("CUTOFF_HOME")
    if home and p.startswith("/"):
        h = _norm(os.path.expanduser(home))
        return h not in ("", "/") and (p == h or p.startswith(h.rstrip("/") + "/"))
    return False


def _norm_keep_home(path: str) -> str:
    p = path.strip().strip("'\"")
    if len(p) > 4096:
        p = p[:4096]
    if p.startswith("/"):
        return _norm(p)
    return p
