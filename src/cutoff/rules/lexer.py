"""A small, linear-time POSIX shell lexer for the gate rules.

It does not execute or expand anything. It splits a command string into pipelines of simple
commands, unquotes words, records redirections and heredoc bodies, and returns the source text
of every command or process substitution (``$(..)``, backticks, ``<(..)``, ``>(..)``) so the
caller can check those as scripts of their own. Unterminated quotes or substitutions do not
raise; the result is marked ``broken`` so the caller can add a conservative check.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

# Characters that end a run of plain word characters.
_PLAIN = re.compile(r"[^\s'\"\\$`;&|()<>#]+")
_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*|[0-9@*#?$!-]")
_DIGITS = re.compile(r"\d+")
_NESTED_SPECIAL = re.compile(r"[\\'\"$`()#]")

_OPERATOR = re.compile(r";;&|;;|;&|&&|\|\||\|&|[|&;()]")
_REDIRECT = re.compile(r"<<<|<<-|<<|&>>|&>|>>|>\||>&|<&|<>|>|<")
_FD_DUP = re.compile(r"\s*(\d+|-)(?=[\s;&|)<>]|$)")
MAX_COMMANDS = 4000


@dataclass
class Word:
    text: str
    subs: list[str] = field(default_factory=list)
    quoted: bool = False

    @property
    def only_sub(self) -> bool:
        """The whole word is one substitution, e.g. ``"$(curl x)"`` or ``<(curl x)``."""
        t = self.text
        return len(self.subs) == 1 and (
            (t.startswith(("$(", "<(", ">(")) and t.endswith(")")) or (t[:1] == t[-1:] == "`")
        )


@dataclass
class Command:
    words: list[Word] = field(default_factory=list)
    redirects: list[tuple[str, Word]] = field(default_factory=list)
    stdin_text: str | None = None  # heredoc or herestring body


@dataclass
class Script:
    pipelines: list[list[Command]] = field(default_factory=list)
    subs: list[str] = field(default_factory=list)
    broken: bool = False
    truncated: bool = False  # more than MAX_COMMANDS commands; the rest was not read


_C_ESCAPES = {
    "a": "\a",
    "b": "\b",
    "e": "\x1b",
    "E": "\x1b",
    "f": "\f",
    "n": "\n",
    "r": "\r",
    "t": "\t",
    "v": "\v",
    "\\": "\\",
    "'": "'",
    '"': '"',
    "?": "?",
}


def ansi_c(s: str, i: int) -> tuple[str, int, bool]:
    """Decode a ``$'...'`` body starting at ``i`` (just past the quote)."""
    out: list[str] = []
    n = len(s)
    while i < n:
        c = s[i]
        if c == "'":
            return "".join(out), i + 1, True
        if c == "\\" and i + 1 < n:
            d = s[i + 1]
            if d in _C_ESCAPES:
                out.append(_C_ESCAPES[d])
                i += 2
            elif d in "xuU":
                width = {"x": 2, "u": 4, "U": 8}[d]
                m = re.match(f"[0-9a-fA-F]{{1,{width}}}", s[i + 2 : i + 2 + width])
                if m:
                    try:
                        out.append(chr(int(m.group(0), 16)))
                    except (ValueError, OverflowError):
                        pass
                    i += 2 + len(m.group(0))
                else:
                    out.append("\\" + d)
                    i += 2
            elif d in "01234567":
                m = re.match(r"[0-7]{1,3}", s[i + 1 : i + 4])
                out.append(chr(int(m.group(0), 8) & 0xFF))  # type: ignore[union-attr]
                i += 1 + len(m.group(0))  # type: ignore[union-attr]
            elif d == "c" and i + 2 < n:
                out.append(chr(ord(s[i + 2]) & 0x1F))
                i += 3
            else:
                out.append("\\" + d)
                i += 2
        else:
            out.append(c)
            i += 1
    return "".join(out), n, False


def scan_nested(s: str, i: int, close: str) -> tuple[int, bool]:
    """Return the index of the ``close`` char (``)`` or `````) that ends a substitution body
    starting at ``i``, honouring quotes and nested substitutions. Linear in the input."""
    stack = [close]
    n = len(s)
    while i < n:
        top = stack[-1]
        if top == "'":
            j = s.find("'", i)
            if j < 0:
                return n, False
            stack.pop()
            i = j + 1
            continue
        m = _NESTED_SPECIAL.search(s, i)
        if m is None:
            return n, False
        i = m.start()
        c = s[i]
        if c == "\\":
            i += 2
            continue
        if top == '"':
            if c == '"':
                stack.pop()
            elif c == "$" and s.startswith("$(", i):
                stack.append(")")
                i += 1
            elif c == "`":
                stack.append("`")
            i += 1
            continue
        if c == top and top in ")`":
            stack.pop()
            if not stack:
                return i, True
        elif c == "'":
            stack.append("'")
        elif c == '"':
            stack.append('"')
        elif c == "`":
            stack.append("`")
        elif c == "(":
            stack.append(")")
        elif c == "#" and top == ")" and (i == 0 or s[i - 1] in " \t\n;&|("):
            j = s.find("\n", i)
            i = n if j < 0 else j
            continue
        i += 1
    return n, False


def _scan_braces(s: str, i: int) -> int:
    """Index just past the ``}`` that closes a ``${`` started before ``i``."""
    depth = 1
    n = len(s)
    while i < n:
        c = s[i]
        if c == "\\":
            i += 2
            continue
        if c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0:
                return i + 1
        i += 1
    return n


def extract_subs(text: str) -> list[str]:
    """Substitutions in text that the shell expands like a double-quoted string
    (an unquoted heredoc body)."""
    subs: list[str] = []
    i = 0
    n = len(text)
    while i < n:
        j_dollar = text.find("$(", i)
        j_tick = text.find("`", i)
        cands = [j for j in (j_dollar, j_tick) if j >= 0]
        if not cands:
            break
        j = min(cands)
        if j == j_dollar:
            end, _ = scan_nested(text, j + 2, ")")
            subs.append(text[j + 2 : end])
        else:
            end, _ = scan_nested(text, j + 1, "`")
            subs.append(text[j + 1 : end])
        i = end + 1
    return subs


class _Lexer:
    def __init__(self, s: str) -> None:
        self.s = s
        self.n = len(s)
        self.script = Script()
        self.pipeline: list[Command] = []
        self.cmd = Command()
        self.buf: list[str] = []
        self.subs: list[str] = []
        self.quoted = False
        self.in_word = False
        self.pending_redirect: str | None = None
        self.heredocs: list[tuple[Command, str, bool, bool]] = []
        self.count = 0

    # word and command assembly

    def end_word(self) -> None:
        if not self.in_word:
            return
        w = Word("".join(self.buf), self.subs, self.quoted)
        self.script.subs.extend(self.subs)
        self.buf, self.subs, self.quoted, self.in_word = [], [], False, False
        op = self.pending_redirect
        if op is None:
            self.cmd.words.append(w)
            return
        self.pending_redirect = None
        if op in ("<<", "<<-"):
            self.heredocs.append((self.cmd, w.text, op == "<<-", w.quoted))
        elif op == "<<<":
            self.cmd.stdin_text = (self.cmd.stdin_text or "") + w.text + "\n"
        self.cmd.redirects.append((op, w))

    def end_command(self) -> None:
        self.end_word()
        if self.cmd.words or self.cmd.redirects:
            self.pipeline.append(self.cmd)
            self.count += 1
            self.cmd = Command()

    def end_pipeline(self) -> None:
        self.end_command()
        if self.pipeline:
            self.script.pipelines.append(self.pipeline)
        self.pipeline = []

    def add(self, text: str) -> None:
        self.buf.append(text)
        self.in_word = True

    def read_heredocs(self, i: int) -> int:
        s = self.s
        for cmd, delim, strip_tabs, quoted in self.heredocs:
            lines: list[str] = []
            while i < self.n:
                j = s.find("\n", i)
                line = s[i:] if j < 0 else s[i:j]
                i = self.n if j < 0 else j + 1
                if (line.lstrip("\t") if strip_tabs else line) == delim:
                    break
                lines.append(line)
            else:
                self.script.broken = self.script.broken or bool(delim)
            body = "\n".join(lines) + "\n"
            cmd.stdin_text = (cmd.stdin_text or "") + body
            if not quoted:
                self.script.subs.extend(extract_subs(body))
        self.heredocs = []
        return i

    # main loop

    def run(self) -> Script:
        s, n = self.s, self.n
        i = 0
        while i < n:
            if self.count > MAX_COMMANDS:
                self.script.truncated = True
                break
            c = s[i]
            m = _PLAIN.match(s, i)
            if m:
                self.add(m.group(0))
                i = m.end()
                continue
            if c == "\n":
                self.end_pipeline()
                i = self.read_heredocs(i + 1) if self.heredocs else i + 1
                continue
            if c in " \t\r\f\v":
                self.end_word()
                i += 1
                continue
            if c == "#" and not self.in_word:
                j = s.find("\n", i)
                i = n if j < 0 else j
                continue
            if c == "#":
                self.add(c)
                i += 1
                continue
            if c == "\\":
                if i + 1 < n and s[i + 1] == "\n":
                    i += 2
                    continue
                if i + 1 < n:
                    self.add(s[i + 1])
                self.quoted = True
                i += 2
                continue
            if c == "'":
                j = s.find("'", i + 1)
                if j < 0:
                    self.script.broken = True
                    j = n
                self.add(s[i + 1 : j])
                self.quoted = True
                i = j + 1
                continue
            if c == '"':
                i = self.double_quoted(i + 1)
                continue
            if c == "$":
                i = self.dollar(i)
                continue
            if c == "`":
                end, ok = scan_nested(s, i + 1, "`")
                self.script.broken |= not ok
                self.subs.append(s[i + 1 : end])
                self.add(s[i : end + 1])
                i = end + 1
                continue
            if c in "<>" and i + 1 < n and s[i + 1] == "(":
                end, ok = scan_nested(s, i + 2, ")")
                self.script.broken |= not ok
                self.subs.append(s[i + 2 : end])
                self.add(s[i : end + 1])
                i = end + 1
                continue
            if c in "<>" or (c == "&" and s.startswith(("&>", "&>>"), i)):
                # an all-digit word right before a redirect is its fd number
                if self.in_word and not self.quoted and _DIGITS.fullmatch("".join(self.buf)):
                    self.buf, self.in_word = [], False
                self.end_word()
                op = _REDIRECT.match(s, i).group(0)  # type: ignore[union-attr]
                i += len(op)
                if op in (">&", "<&"):
                    m2 = _FD_DUP.match(s, i)
                    if m2:
                        i = m2.end()
                        continue
                    op = ">"
                self.pending_redirect = op
                continue
            mo = _OPERATOR.match(s, i)
            if mo is not None:
                op = mo.group(0)
                i += len(op)
                if op in ("|", "|&"):
                    self.end_command()
                else:
                    self.end_pipeline()
                continue
            self.add(c)
            i += 1
        self.end_pipeline()
        if self.heredocs:
            self.read_heredocs(n)
            self.script.broken = True
        if self.pending_redirect is not None:
            self.pending_redirect = None
        return self.script

    def dollar(self, i: int) -> int:
        s, n = self.s, self.n
        if s.startswith("$'", i):
            text, j, ok = ansi_c(s, i + 2)
            self.script.broken |= not ok
            self.add(text)
            self.quoted = True
            return j
        if s.startswith('$"', i):
            return self.double_quoted(i + 2)
        if s.startswith("$((", i):
            end, ok = scan_nested(s, i + 3, ")")
            end2 = end + 1 if end + 1 < n and s[end + 1] == ")" else end
            self.script.broken |= not ok
            self.add(s[i : end2 + 1])
            return end2 + 1
        if s.startswith("$(", i):
            end, ok = scan_nested(s, i + 2, ")")
            self.script.broken |= not ok
            self.subs.append(s[i + 2 : end])
            self.add(s[i : end + 1])
            return end + 1
        if s.startswith("${", i):
            end = _scan_braces(s, i + 2)
            inner = s[i + 2 : end - 1]
            self.subs.extend(extract_subs(inner))
            self.add(s[i:end])
            return end
        m = _NAME.match(s, i + 1)
        if m:
            self.add(s[i : m.end()])
            return m.end()
        self.add("$")
        return i + 1

    def double_quoted(self, i: int) -> int:
        s, n = self.s, self.n
        self.quoted = True
        self.in_word = True
        while i < n:
            c = s[i]
            if c == '"':
                return i + 1
            if c == "\\" and i + 1 < n:
                d = s[i + 1]
                if d in '$`"\\':
                    self.add(d)
                elif d != "\n":
                    self.add("\\" + d)
                i += 2
                continue
            if c == "$" and (s.startswith(("$(", "${"), i) or _NAME.match(s, i + 1)):
                i = self.dollar(i)
                continue
            if c == "`":
                end, ok = scan_nested(s, i + 1, "`")
                self.script.broken |= not ok
                self.subs.append(s[i + 1 : end])
                self.add(s[i : end + 1])
                i = end + 1
                continue
            j = i + 1
            while j < n and s[j] not in '"\\$`':
                j += 1
            self.add(s[i:j])
            i = j
        self.script.broken = True
        return n


def lex(s: str) -> Script:
    return _Lexer(s).run()


_NAIVE_SPLIT = re.compile(r"&&|\|\||[;|&\n(){}`]|\$\(")


def naive_commands(s: str) -> list[list[str]]:
    """Quote-blind split used only when the lexer reports broken input."""
    out: list[list[str]] = []
    for seg in _NAIVE_SPLIT.split(s):
        words = seg.replace("'", " ").replace('"', " ").split()
        if words:
            out.append(words)
    return out
