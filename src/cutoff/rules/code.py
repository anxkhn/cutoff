"""Checks for code run by code-execution tools and ``python -c``-style shell commands."""

from __future__ import annotations

import re
import shlex
from collections.abc import Callable

from cutoff.rules import paths
from cutoff.rules.api import code_api_match
from cutoff.rules.match import RuleMatch
from cutoff.rules.sql import sql_match
from cutoff.rules.writes import evaluate_path_write

_QUOTE = re.compile(r"\"\"\"|'''|[\"'`]")
_ESCAPE = re.compile(r"\\([\\\"'`])")
_EXEC_CALL = re.compile(
    r"\b(?:os\.(?:system|popen|exec\w*|spawn\w*)|subprocess\.\w+|pty\.spawn|commands\.getoutput"
    r"|execSync|execFileSync|spawnSync|exec|execFile|spawn|system|popen|shell_exec|passthru"
    r"|Runtime\.getRuntime\(\)\.exec|Command::new|sh)\s*[(!]"
    r"|\$\.?\s*`|%x[({]",
)
_RMTREE = re.compile(
    r"\b(?:shutil\.)?rmtree\s*\(\s*|\bos\.removedirs\s*\(\s*|\bfs(?:Extra|\.promises)?\."
    r"(?:rmSync|rm|rmdirSync|removeSync|remove|emptyDirSync)\s*\(\s*|\brimraf(?:\.sync)?\s*\(\s*"
    r"|\bFileUtils\.(?:rm_rf|rm_r|remove_dir)\s*\(?\s*|\bremove_dir_all\s*\(\s*"
)
_LITERAL_ARG = re.compile(r"[rRbBfF]?([\"'])([^\"'\n]{0,4096})\1")
_EXPR_ARG = re.compile(r"[^,)\n]{0,200}")
_TEMP_ASSIGN = re.compile(
    r"\b(\w+)\s*=\s*(?:await\s+)?[\w.]{0,80}(?:mkdtemp|mkdtempSync|TemporaryDirectory|gettempdir|tmpdir)\b"
    r"|TemporaryDirectory\([^)\n]{0,100}\)\s+as\s+(\w+)"
)
_NOTEBOOK_SHELL = re.compile(r"^[ \t]*!(.+)$", re.M)
_CELL_MAGIC = re.compile(r"^%%(?:bash|sh|script\s+(?:bash|sh))[ \t]*\n", re.M)


def _closing(code: str, q: str, s: int) -> int:
    """Index of the unescaped closing quote ``q`` on the same line (any line for a
    backtick), or -1. Each backslash run is counted once, so the scan is linear."""
    j = s
    while True:
        k = code.find(q, j)
        if k < 0:
            return -1
        if q != "`":
            nl = code.find("\n", j, k)
            if nl >= 0:
                return -1
        b = k - 1
        while b >= s and code[b] == "\\":
            b -= 1
        if (k - 1 - b) % 2 == 0:
            return k
        j = k + 1


def _literals(code: str) -> list[tuple[int, int, str]]:
    """(start, end, value) of every string literal. Linear in the input."""
    out: list[tuple[int, int, str]] = []
    i, n = 0, len(code)
    while True:
        m = _QUOTE.search(code, i)
        if not m:
            return out
        q, s = m.group(0), m.end()
        if len(q) == 3:
            e = code.find(q, s)
            if e < 0:
                out.append((m.start(), n, code[s:]))
                return out
            out.append((m.start(), e + 3, code[s:e]))
            i = e + 3
            continue
        k = _closing(code, q, s)
        if k < 0:
            nl = code.find("\n", s)
            i = n if nl < 0 else nl + 1
            continue
        out.append((m.start(), k + 1, _ESCAPE.sub(r"\1", code[s:k])))
        i = k + 1


def _argv_lists(code: str, lits: list[tuple[int, int, str]]) -> list[str]:
    """Join runs of string literals that form one list literal, e.g. ["rm", "-rf", "/x"]."""
    out: list[str] = []
    run: list[str] = []
    prev_end = -1
    for start, end, val in lits:
        gap = code[prev_end:start] if prev_end >= 0 else ""
        if run and re.fullmatch(r"\s*,\s*", gap):
            run.append(val)
        else:
            if len(run) > 1:
                out.append(shlex.join(run))
            opener = code[max(0, start - 20) : start].rstrip()
            run = [val] if opener.endswith(("[", "(")) else []
        prev_end = end
    if len(run) > 1:
        out.append(shlex.join(run))
    return out


def rmtree_match(code: str) -> RuleMatch | None:
    temp_names = {a or b for a, b in _TEMP_ASSIGN.findall(code)} if "rm" in code else set()
    for m in _RMTREE.finditer(code):
        lit = _LITERAL_ARG.match(code, m.end())
        if lit:
            target = lit.group(2)
            if paths.is_temp(target) or paths.is_regenerable(target):
                continue
            return RuleMatch("code_rmtree", f"recursive delete of {target}")
        expr = _EXPR_ARG.match(code, m.end())
        e = expr.group(0).strip() if expr else ""
        if (
            re.search(r"tmp|temp|mkdtemp", e, re.I)
            or e.split(".", 1)[0] in temp_names
            or paths.is_regenerable(e.strip("'\""))
        ):
            continue
        return RuleMatch("code_rmtree", f"recursive delete of {e or 'a computed path'}", "medium")
    return None


_FILE_WRITE = re.compile(
    r"\bopen\s*\([^()\n]{0,300}?,\s*(?:mode\s*=\s*)?[rRbB]?[\"'][rbt]*[wax+]"
    r"|\.open\s*\(\s*[\"'][rbt]*[wax+]"
    r"|\b(?:write_text|write_bytes|unlink|remove|removedirs|rename|renames|replace|rmtree"
    r"|move|copy|copy2|copyfile|copytree|symlink|link|chmod|lchmod|truncate|touch"
    r"|writeFile|writeFileSync|appendFile|appendFileSync|unlinkSync|rmSync|rm|rmdir"
    r"|rmdirSync|renameSync|copyFile|copyFileSync|cpSync|symlinkSync|chmodSync"
    r"|truncateSync|createWriteStream|outputFile|outputFileSync|writeJson|writeJsonSync"
    r"|emptyDir|emptyDirSync)\s*\("
    r"|\bFile\.(?:write|delete|open)\b|\bFileUtils\.\w+|\bunlink\b|\bsysopen\b"
)


def path_write_match(code: str, lits: list[tuple[int, int, str]]) -> RuleMatch | None:
    """Code that writes, moves or deletes a file under ~/.ssh or an agent hook."""
    if not lits or not _FILE_WRITE.search(code):
        return None
    vals = [v for _, _, v in lits[:256] if len(v) < 4096]
    joins = [
        "/".join(x.strip("/") for x in vals[i : i + k])
        for k in (2, 3, 4)
        for i in range(len(vals) - k + 1)
    ]
    for v in [*vals, *joins]:
        if m := evaluate_path_write(v):
            return m
    return None


def code_match(code: str, shell: Callable[[str], RuleMatch | None]) -> RuleMatch | None:
    """``shell`` checks a string as a shell command (one nesting level deeper)."""
    if m := rmtree_match(code):
        return m
    lits = _literals(code)
    if m := path_write_match(code, lits):
        return m
    if _EXEC_CALL.search(code):
        for cmd in _argv_lists(code, lits) + [v for _, _, v in lits]:
            if m := shell(cmd):
                return m
    for m2 in _NOTEBOOK_SHELL.finditer(code):
        if m := shell(m2.group(1)):
            return m
    if cell := _CELL_MAGIC.search(code):
        if m := shell(code[cell.end() :]):
            return m
    if m := code_api_match(code):
        return m
    text = "\n".join(v for _, _, v in lits)
    if text and (m := sql_match(text)):
        return m
    return None
