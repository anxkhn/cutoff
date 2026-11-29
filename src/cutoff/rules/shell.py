"""Check shell command strings: unwrap wrappers, follow nested scripts, apply command rules."""

from __future__ import annotations

import base64
import binascii
import re
import time
from collections.abc import Callable

from cutoff.rules import commands as C
from cutoff.rules import paths
from cutoff.rules.code import code_match
from cutoff.rules.lexer import Command, ansi_c, lex, naive_commands, scan_nested
from cutoff.rules.match import RuleMatch
from cutoff.rules.sql import sql_match
from cutoff.rules.writes import evaluate_path_write

MAX_INPUT = 64 * 1024  # characters of command text checked per tool call
MAX_DEPTH = 8  # nested shells, substitutions, eval, ssh ...
MAX_WORK = 2 * MAX_INPUT  # characters lexed per tool call, counting each nesting level
MAX_COMMANDS = 2000  # simple commands checked per tool call, nested ones included
MAX_STAGES = 64  # upstream pipeline stages read when a stage runs its stdin
TIME_BUDGET_S = 0.5

_FORMAT_CHARS = re.compile("[\u00ad\u180e\u200b-\u200f\u202a-\u202e\u2060-\u2064\ufeff]")
_ASSIGN = re.compile(r"[A-Za-z_][A-Za-z0-9_]*(?:\[[^\]]*\])?\+?=")
_VAR_REF = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)")
_MKTEMP = re.compile(r"(?:\$\(|`)\s*mktemp\b")
MAX_VAR = 4096

SHELLS = {"sh", "bash", "zsh", "dash", "ksh", "mksh", "ash", "fish", "yash", "posh", "rbash"}
RESERVED_SKIP = {
    "if",
    "then",
    "else",
    "elif",
    "fi",
    "do",
    "done",
    "while",
    "until",
    "!",
    "{",
    "}",
    "esac",
    "time",
    "coproc",
    "((",
}
RESERVED_STOP = {"for", "select", "case", "function", "[[", "[", "test", "in", "]]"}
DOWNLOADERS = {
    "curl",
    "wget",
    "fetch",
    "http",
    "https",
    "xh",
    "xhs",
    "curlie",
    "aria2c",
    "iwr",
    "irm",
    "invoke-webrequest",
    "invoke-restmethod",
    "nc",
    "ncat",
    "socat",
}
INTERPRETERS = re.compile(
    r"(?:python[\d.]*|pypy[\d.]*|node|nodejs|bun|deno|perl|ruby|php|osascript)"
)
CODE_FLAGS = {
    "python": {"-c"},
    "pypy": {"-c"},
    "node": {"-e", "--eval", "-p", "--print"},
    "nodejs": {"-e", "--eval", "-p", "--print"},
    "bun": {"-e", "--eval", "-p", "--print"},
    "deno": {"eval"},
    "perl": {"-e", "-E"},
    "ruby": {"-e"},
    "php": {"-r"},
    "osascript": {"-e"},
}
SQL_CLIENTS = {
    "psql",
    "pgcli",
    "mysql",
    "mariadb",
    "mycli",
    "sqlite3",
    "sqlite",
    "litecli",
    "duckdb",
    "clickhouse-client",
    "sqlcmd",
    "snowsql",
    "cqlsh",
    "usql",
    "mongosh",
    "mongo",
    "redis-cli",
    "valkey-cli",
    "keydb-cli",
}
SQL_SUBCOMMANDS = {
    "wrangler": ("d1", "execute"),
    "turso": ("db", "shell"),
    "pscale": ("shell",),
    "bq": ("query",),
    "cockroach": ("sql",),
    "clickhouse": ("client",),
    "heroku": ("pg:psql",),
    "supabase": ("db", "query"),
}

# prefix command -> (options that take a value, positional words to skip before the command)
PREFIXES: dict[str, tuple[set[str], int]] = {
    "sudo": (
        {"-u", "-g", "-h", "-p", "-U", "-C", "-D", "-r", "-t", "-T", "-R", "--user", "--group"},
        0,
    ),
    "doas": ({"-u", "-C"}, 0),
    "env": ({"-u", "-C", "--unset", "--chdir"}, 0),
    "nohup": (set(), 0),
    "setsid": (set(), 0),
    "time": ({"-f", "-o", "--format", "--output"}, 0),
    "exec": ({"-a"}, 0),
    "command": (set(), 0),
    "builtin": (set(), 0),
    "nice": ({"-n", "--adjustment"}, 0),
    "ionice": ({"-c", "-n", "-p", "-P", "-u", "--class", "--classdata"}, 0),
    "chrt": (set(), -1),
    "taskset": (set(), 1),
    "timeout": ({"-s", "-k", "--signal", "--kill-after"}, 1),
    "stdbuf": ({"-i", "-o", "-e"}, 0),
    "busybox": (set(), 0),
    "unbuffer": (set(), 0),
    "caffeinate": ({"-t", "-w"}, 0),
    "systemd-run": (
        {"-u", "--unit", "-p", "--property", "-E", "--setenv", "-M", "-H", "--description"},
        0,
    ),
    "chroot": ({"--userspec", "--groups"}, 1),
    "xargs": (
        {"-I", "-n", "-P", "-L", "-d", "-E", "-s", "-a", "--arg-file", "--delimiter"},
        0,
    ),
    "npx": ({"-p", "--package"}, 0),
    "pnpx": ({"-p", "--package"}, 0),
    "bunx": ({"-p", "--package"}, 0),
    "dotenv": ({"-e", "-c", "-v"}, 0),
    "with-contenv": (set(), 0),
    "firejail": (set(), 0),
    "proxychains": ({"-f"}, 0),
    "proxychains4": ({"-f"}, 0),
    "torsocks": (set(), 0),
    "strace": ({"-o", "-e", "-p", "-s"}, 0),
    "ltrace": ({"-o", "-e", "-p", "-s"}, 0),
    "valgrind": (set(), 0),
    "catchsegv": (set(), 0),
}
# two-word prefixes: (first, second) -> options that take a value
PREFIXES2: dict[tuple[str, str], set[str]] = {
    ("railway", "run"): {"-s", "--service", "-e", "--environment"},
    ("doppler", "run"): {"-p", "--project", "-c", "--config", "--token"},
    ("op", "run"): {"--env-file"},
    ("infisical", "run"): {"--env", "--projectId", "--path"},
    ("dotenvx", "run"): {"-f", "--env-file"},
    ("heroku", "run"): {"-a", "--app", "-s", "--size", "-e", "--env", "-r", "--remote"},
    ("pnpm", "dlx"): set(),
    ("pnpm", "exec"): set(),
    ("yarn", "dlx"): set(),
    ("yarn", "exec"): set(),
    ("npm", "exec"): {"-p", "--package"},
    ("bundle", "exec"): set(),
    ("poetry", "run"): set(),
    ("uv", "run"): {"--with", "--python", "-p", "--project", "--directory"},
    ("pipenv", "run"): set(),
    ("pdm", "run"): set(),
    ("hatch", "run"): set(),
    ("nix", "shell"): set(),
    ("aws-vault", "exec"): set(),
}


def _basename(w: str) -> str:
    return w.rsplit("/", 1)[-1]


def _skip_options(words: list[str], with_arg: set[str]) -> list[str]:
    i = 0
    while i < len(words):
        w = words[i]
        if w == "--":
            return words[i + 1 :]
        if not w.startswith("-") or w == "-":
            break
        i += 2 if w in with_arg else 1
    return words[i:]


def _sub_body(word: str) -> str | None:
    """The script inside a word that is exactly one substitution."""
    if len(word) >= 3 and word[:2] in ("$(", "<(", ">(") and word.endswith(")"):
        end, ok = scan_nested(word, 2, ")")
        return word[2:end] if ok and end == len(word) - 1 else None
    if len(word) >= 2 and word[0] == word[-1] == "`":
        end, ok = scan_nested(word, 1, "`")
        return word[1:end] if ok and end == len(word) - 1 else None
    return None


def _c_unescape(s: str) -> str:
    return ansi_c(s.replace("'", "\\'") + "'", 0)[0]


def _decode_b64(s: str) -> str | None:
    t = re.sub(r"\s+", "", s)
    if not t or len(t) > MAX_INPUT:
        return None
    try:
        raw = base64.b64decode(t + "=" * (-len(t) % 4), validate=False)
    except (binascii.Error, ValueError):
        try:
            raw = base64.urlsafe_b64decode(t + "=" * (-len(t) % 4))
        except (binascii.Error, ValueError):
            return None
    return raw.decode("utf-8", "replace")


class Ctx:
    def __init__(self) -> None:
        self.depth = 0
        self.deadline = time.monotonic() + TIME_BUDGET_S
        self.vars: dict[str, str] = {}
        self.temp_vars: set[str] = set()
        self.cwd: str | None = None
        self.commands = 0
        self.work = 0

    # nesting

    def _nested(self, fn: Callable[[str], RuleMatch | None], text: str) -> RuleMatch | None:
        if self.depth >= MAX_DEPTH:
            return RuleMatch(
                "too_complex", "command nests shells or substitutions too deeply to check", "medium"
            )
        self.depth += 1
        try:
            return fn(text)
        finally:
            self.depth -= 1

    def script(self, text: str) -> RuleMatch | None:
        self.work += len(text)
        if self.work > MAX_WORK:
            return _too_complex("command too large to check once nested scripts are unwrapped")
        return self._nested(lambda t: _eval_script(t, self), text)

    def code(self, text: str) -> RuleMatch | None:
        return self._nested(lambda t: code_match(t, self.script), text)

    def expired(self) -> bool:
        return time.monotonic() > self.deadline

    # variables

    def expand(self, word: str) -> str:
        if "$" not in word or not self.vars:
            return word

        def sub(m: re.Match[str]) -> str:
            name = m.group(1) or m.group(2)
            return self.vars.get(name, m.group(0))

        out = _VAR_REF.sub(sub, word)
        return out if len(out) <= MAX_INPUT else word

    def assign(self, word: str) -> None:
        name, _, value = word.partition("=")
        name = name.rstrip("+").split("[", 1)[0]
        value = self.expand(value)
        if len(value) > MAX_VAR:
            self.vars.pop(name, None)
            self.temp_vars.discard(name)
            return
        self.vars[name] = value
        if _MKTEMP.match(value) or paths.is_temp(value, self.temp_vars):
            self.temp_vars.add(name)
        else:
            self.temp_vars.discard(name)


def _too_complex(why: str) -> RuleMatch:
    return RuleMatch("too_complex", why, "medium")


def _eval_script(text: str, ctx: Ctx) -> RuleMatch | None:
    script = lex(text)
    if script.truncated:
        return _too_complex("too many commands to check")
    for pipeline in script.pipelines:
        for i, cmd in enumerate(pipeline):
            ctx.commands += 1
            if ctx.commands > MAX_COMMANDS:
                return _too_complex("too many commands to check")
            if ctx.expired():
                return _too_complex("command took too long to check")
            if m := _eval_command(cmd, pipeline[max(0, i - MAX_STAGES) : i], ctx):
                return m
    for sub in script.subs:
        if m := ctx.script(sub):
            return m
    if script.broken:
        for words in naive_commands(text):
            ctx.commands += 1
            if ctx.commands > MAX_COMMANDS or ctx.expired():
                return _too_complex("command took too long to check")
            if m := _eval_words([ctx.expand(w) for w in words], None, [], ctx):
                return m
        if m := _naive_pipe_to_shell(text):
            return m
    return None


def _naive_pipe_to_shell(text: str) -> RuleMatch | None:
    for stmt in re.split(r"[;&\n]", text):
        stages = stmt.split("|")
        downloaded = False
        for st in stages:
            words = st.replace("'", " ").replace('"', " ").split()
            if not words:
                continue
            w0 = _basename(words[0])
            if downloaded and (w0 in SHELLS or w0 == "sudo" or INTERPRETERS.fullmatch(w0)):
                return _curl_pipe()
            downloaded |= w0 in DOWNLOADERS
    return None


def _curl_pipe() -> RuleMatch:
    return RuleMatch("curl_pipe_sh", "piping a downloaded script into a shell")


def _obfuscated() -> RuleMatch:
    return RuleMatch("obfuscated_exec", "runs decoded or computed text as a command", "medium")


# static output of simple pipelines (echo/printf/cat <<EOF | base64 -d ...)


def _produce(cmds: list[Command], ctx: Ctx) -> tuple[str | None, set[str]]:
    out: str | None = None
    flags: set[str] = set()
    for c in cmds:
        words = _unwrap_simple([ctx.expand(w.text) for w in c.words])
        stdin = c.stdin_text if c.stdin_text is not None else out
        if not words:
            out = stdin
            continue
        w0 = _basename(words[0])
        args = words[1:]
        if w0 in DOWNLOADERS:
            flags.add("download")
            out = None
        elif w0 == "echo":
            opts = [a for a in args[:3] if re.fullmatch(r"-[neE]+", a)]
            text = " ".join(args[len(opts) :])
            out = (_c_unescape(text) if any("e" in o for o in opts) else text) + "\n"
        elif w0 == "printf":
            out = _printf(args)
        elif w0 in ("cat", "tee") and not [a for a in args if not a.startswith("-")]:
            out = stdin
        elif w0 == "tee":
            out = stdin
        elif w0 in ("base64", "b64", "gbase64") and any(
            a in ("-d", "--decode", "-D") or re.fullmatch(r"-\w*d\w*", a) for a in args
        ):
            flags.add("decode")
            out = _decode_b64(stdin) if stdin is not None else None
        elif w0 == "openssl" and "base64" in args and "-d" in args:
            flags.add("decode")
            out = _decode_b64(stdin) if stdin is not None else None
        elif w0 == "xxd" and "-r" in args:
            flags.add("decode")
            out = None
            if stdin is not None and "-p" in args:
                try:
                    out = bytes.fromhex(re.sub(r"\s+", "", stdin)).decode("utf-8", "replace")
                except ValueError:
                    out = None
        elif w0 == "rev":
            out = "\n".join(line[::-1] for line in stdin.split("\n")) if stdin is not None else None
        elif w0 in ("tr", "gunzip", "zcat", "gzip", "bzip2", "bunzip2", "xz", "unxz", "zstd"):
            flags.add("decode")
            out = None
        else:
            out = None
    return out, flags


def _unwrap_simple(words: list[str]) -> list[str]:
    """Drop assignments, reserved words and prefix commands (no nested scripts)."""
    for _ in range(64):
        if not words:
            return words
        name = _basename(words[0])
        if _ASSIGN.match(words[0]) or name in RESERVED_SKIP:
            words = words[1:]
        elif name in PREFIXES:
            with_arg, positional = PREFIXES[name]
            words = _skip_options(words[1:], with_arg)
            while words and _ASSIGN.match(words[0]):
                words = words[1:]
            if positional == -1:
                while words and words[0].isdigit():
                    words = words[1:]
            else:
                words = words[positional:]
        elif len(words) > 1 and (name, words[1]) in PREFIXES2:
            words = _skip_options(words[2:], PREFIXES2[(name, words[1])])
        else:
            return [name, *words[1:]]
    return []


def _printf(args: list[str]) -> str | None:
    if not args:
        return None
    fmt, vals = _c_unescape(args[0]), list(args[1:])

    def sub(m: re.Match[str]) -> str:
        if m.group(0) == "%%":
            return "%"
        return vals.pop(0) if vals else ""

    out = re.sub(r"%%|%[-+ #0]*\d*(?:\.\d+)?[sbdiuxXcq]", sub, fmt)
    return out + (" ".join(vals) if vals else "")


def _sink_sub(body: str, ctx: Ctx) -> RuleMatch | None:
    """``body`` is a substitution whose output runs as a script."""
    script = lex(body)
    if not script.pipelines:
        return None
    return _sink(script.pipelines[-1], ctx, ctx.script)


def _sink(
    cmds: list[Command], ctx: Ctx, run: Callable[[str], RuleMatch | None]
) -> RuleMatch | None:
    out, flags = _produce(cmds, ctx)
    if "download" in flags:
        return _curl_pipe()
    if out is not None and out.strip():
        if m := run(out):
            return m
        if "decode" in flags:
            return None
    if "decode" in flags:
        return _obfuscated()
    return None


def _stdin_script(
    cmd: Command | None,
    upstream: list[Command],
    ctx: Ctx,
    run: Callable[[str], RuleMatch | None],
    words: list[str] | None = None,
) -> RuleMatch | None:
    """A command reads its program from stdin: heredoc, ``< <(...)`` or the pipeline."""
    if cmd is not None:
        if cmd.stdin_text is not None and (m := run(ctx.expand(cmd.stdin_text))):
            return m
        for op, target in cmd.redirects:
            if op == "<" and (body := _sub_body(target.text)) is not None:
                if m := _sink_sub(body, ctx):
                    return m
    if upstream:
        return _sink(upstream, ctx, run)
    return None


# one command


def _eval_command(cmd: Command, upstream: list[Command], ctx: Ctx) -> RuleMatch | None:
    words = [w.text for w in cmd.words]
    while words and _ASSIGN.match(words[0]):
        ctx.assign(words[0])
        words = words[1:]
    words = [ctx.expand(w) for w in words]
    for op, target in cmd.redirects:
        if op in (">", ">>", ">|", "&>", "&>>", "<>"):
            if m := _written(ctx.expand(target.text), ctx):
                return m
    if not words:
        return None
    return _eval_words(words, cmd, upstream, ctx)


def _written(path: str, ctx: Ctx) -> RuleMatch | None:
    return evaluate_path_write(paths.join(ctx.cwd, path))


def _eval_words(
    words: list[str], cmd: Command | None, upstream: list[Command], ctx: Ctx
) -> RuleMatch | None:
    for _ in range(64):
        if not words:
            return None
        w0 = words[0]
        if (body := _sub_body(w0)) is not None:
            return _sink_sub(body, ctx)
        if w0.startswith("$"):
            return None
        name = _basename(w0)
        if name in RESERVED_SKIP or w0 in RESERVED_SKIP:
            words = words[1:]
            continue
        if name in RESERVED_STOP:
            return None
        if _ASSIGN.match(w0):
            ctx.assign(w0)
            words = words[1:]
            continue
        if name in PREFIXES:
            m, words = _strip_prefix(name, words, ctx)
            if m is not None:
                return m
            continue
        if len(words) > 1 and (name, words[1]) in PREFIXES2:
            words = _skip_options(words[2:], PREFIXES2[(name, words[1])])
            continue
        words = [name, *words[1:]]
        return _final(words, cmd, upstream, ctx)
    return _too_complex("too many command prefixes to check")


def _strip_prefix(name: str, words: list[str], ctx: Ctx) -> tuple[RuleMatch | None, list[str]]:
    with_arg, positional = PREFIXES[name]
    rest = words[1:]
    if name == "env":
        for i, w in enumerate(rest):
            if w in ("-S", "--split-string") and i + 1 < len(rest):
                return ctx.script(" ".join(rest[i + 1 :])), []
            if w.startswith(("-S", "--split-string=")) and len(w) > 2 and not w.startswith("--u"):
                val = w.split("=", 1)[1] if w.startswith("--") else w[2:]
                return ctx.script(" ".join([val, *rest[i + 1 :]])), []
    if (
        name == "sudo"
        and any(o in rest for o in ("-s", "-i"))
        and not _skip_options(rest, with_arg)
    ):
        return None, []
    rest = _skip_options(rest, with_arg)
    while rest and _ASSIGN.match(rest[0]):
        rest = rest[1:]
    if positional == -1:
        while rest and re.fullmatch(r"\d+", rest[0]):
            rest = rest[1:]
    else:
        rest = rest[positional:]
    if name == "xargs":
        rest = _skip_options(rest, with_arg)
    return None, rest


def _final(
    words: list[str], cmd: Command | None, upstream: list[Command], ctx: Ctx
) -> RuleMatch | None:
    w0 = words[0]
    rest = words[1:]
    if w0 == "ssh-copy-id":
        return RuleMatch("ssh_write", "ssh-copy-id writes into ~/.ssh/authorized_keys")
    for t in C.write_targets(words):
        if m := _written(t, ctx):
            return m

    # nested scripts
    if w0 in SHELLS:
        return _shell(words, cmd, upstream, ctx)
    if w0 == "eval":
        for w in rest:
            if (body := _sub_body(w)) is not None and (m := _sink_sub(body, ctx)):
                return m
        return ctx.script(" ".join(rest))
    if w0 in ("source", "."):
        if rest and (body := _sub_body(rest[0])) is not None:
            return _sink_sub(body, ctx)
        if rest and rest[0] in ("/dev/stdin", "-"):
            return _stdin_script(cmd, upstream, ctx, ctx.script)
        return None
    if w0 in ("alias",):
        for w in rest:
            if "=" in w and (m := ctx.script(w.split("=", 1)[1])):
                return m
        return None
    if w0 == "trap" and rest:
        return ctx.script(rest[0])
    if w0 in ("export", "declare", "typeset", "local", "readonly"):
        for w in rest:
            if _ASSIGN.match(w):
                ctx.assign(w)
        return None
    if w0 in ("watch",):
        inner = _skip_options(rest, {"-n", "--interval", "-d", "--differences"})
        return ctx.script(" ".join(inner)) if inner else None
    if w0 in ("su", "runuser"):
        for i, w in enumerate(rest):
            if w in ("-c", "--command") and i + 1 < len(rest):
                return ctx.script(rest[i + 1])
            if w.startswith("--command="):
                return ctx.script(w.split("=", 1)[1])
        if "--" in rest:
            return _eval_words(rest[rest.index("--") + 1 :], None, [], ctx)
        return None
    if w0 == "flock":
        rest = _skip_options(rest, {"-w", "--wait", "--timeout", "-E", "--conflict-exit-code"})
        for i, w in enumerate(rest):
            if w in ("-c", "--command") and i + 1 < len(rest):
                return ctx.script(rest[i + 1])
        return _eval_words(rest[1:], None, [], ctx)
    if w0 in ("ssh", "autossh"):
        return _ssh(rest, cmd, upstream, ctx)
    if (
        w0 in ("docker", "podman", "nerdctl", "kubectl", "oc", "docker-compose")
        and (inner := _exec_inner(w0, rest)) is not None
    ):
        return _eval_words(inner, None, [], ctx) if inner else None
    if INTERPRETERS.fullmatch(w0):
        return _interpreter(words, cmd, upstream, ctx)
    if w0 in ("cd", "pushd"):
        target = next((w for w in rest if not w.startswith("-")), None)
        ctx.cwd = None if target in (None, "~", "-") else paths.join(ctx.cwd, target)
        return None
    if w0 == "find":
        return _find(words, ctx)

    # direct rules
    if m := C.rm_match(words, ctx.temp_vars):
        return m
    if w0 == "git":
        return C.git_match(words)
    if w0 in ("chmod", "chown"):
        return C.chmod_match(words)
    if m := C.infra_match(words):
        return m
    if m := C.api_match(words):
        return m
    if m := _sql_client(words, cmd, upstream, ctx):
        return m
    if w0 in ("python", "python3") and rest[:1] == ["manage.py"]:
        return C.infra_match(["manage.py", *rest[1:]])
    return None


def _shell(
    words: list[str], cmd: Command | None, upstream: list[Command], ctx: Ctx
) -> RuleMatch | None:
    rest = words[1:]
    has_c = stdin = False
    i = 0
    while i < len(rest):
        w = rest[i]
        if w == "--" or w == "-":
            i += 1
            break
        if w in ("-o", "+o", "-O", "+O", "--rcfile", "--init-file"):
            i += 2
            continue
        if re.fullmatch(r"[-+][A-Za-z]*c[A-Za-z]*", w) and not w.startswith("--"):
            has_c = True
        elif w == "--command":
            has_c = True
        elif re.fullmatch(r"-[A-Za-z]*s[A-Za-z]*", w):
            stdin = True
        elif not w.startswith(("-", "+")):
            break
        i += 1
    tail = rest[i:]
    if has_c:
        if not tail:
            return None
        body = _sub_body(tail[0])
        if body is not None and (m := _sink_sub(body, ctx)):
            return m
        return ctx.script(tail[0])
    if tail and not stdin:
        body = _sub_body(tail[0])
        return _sink_sub(body, ctx) if body is not None else None
    return _stdin_script(cmd, upstream, ctx, ctx.script)


def _interpreter(
    words: list[str], cmd: Command | None, upstream: list[Command], ctx: Ctx
) -> RuleMatch | None:
    w0 = words[0]
    family = re.sub(r"[\d.]+$", "", w0)
    flags = CODE_FLAGS.get(family, set())
    rest = words[1:]
    for i, w in enumerate(rest):
        if w in flags and i + 1 < len(rest):
            return ctx.code(rest[i + 1])
        for f in flags:
            if f.startswith("-") and not f.startswith("--") and w.startswith(f) and len(w) > 2:
                return ctx.code(w[len(f) :])
        if w in ("-m", "--module") or (not w.startswith("-") and w not in flags):
            if (body := _sub_body(w)) is not None:
                return (
                    _sink(lex(body).pipelines[-1], ctx, ctx.code) if lex(body).pipelines else None
                )
            return None
    out, flags_seen = _produce(upstream, ctx) if upstream else (None, set())
    if "download" in flags_seen:
        return _curl_pipe()
    return _stdin_script(cmd, upstream, ctx, ctx.code)


def _ssh(
    rest: list[str], cmd: Command | None, upstream: list[Command], ctx: Ctx
) -> RuleMatch | None:
    with_arg = {
        "-p",
        "-i",
        "-l",
        "-o",
        "-F",
        "-J",
        "-L",
        "-R",
        "-D",
        "-b",
        "-c",
        "-E",
        "-e",
        "-m",
        "-O",
        "-Q",
        "-S",
        "-W",
        "-w",
        "-B",
        "-I",
    }
    rest = _skip_options(rest, with_arg)
    if not rest:
        return None
    remote = rest[1:]
    if remote:
        return ctx.script(" ".join(remote))
    return _stdin_script(cmd, upstream, ctx, ctx.script)


def _exec_inner(w0: str, rest: list[str]) -> list[str] | None:
    """The command run by ``docker exec``/``kubectl exec``; None when not an exec."""
    if w0 in ("kubectl", "oc"):
        if "exec" not in rest:
            return None
        if "--" in rest:
            return rest[rest.index("--") + 1 :]
        after = _skip_options(
            rest[rest.index("exec") + 1 :], {"-c", "--container", "-n", "--namespace", "-f"}
        )
        return after[1:]
    sub = rest
    if w0 == "docker-compose" or rest[:1] == ["compose"]:
        sub = rest if w0 == "docker-compose" else rest[1:]
        sub = _skip_options(sub, {"-f", "--file", "-p", "--project-name", "--env-file"})
        if sub[:1] not in (["exec"], ["run"]):
            return None
        after = _skip_options(
            sub[1:], {"-e", "--env", "-u", "--user", "-w", "--workdir", "--index"}
        )
        return after[1:]
    if sub[:1] != ["exec"]:
        return None
    after = _skip_options(
        sub[1:], {"-e", "--env", "-u", "--user", "-w", "--workdir", "--env-file", "--detach-keys"}
    )
    return after[1:]


def _find(words: list[str], ctx: Ctx) -> RuleMatch | None:
    starts, name, _, execs = C.find_parts(words)
    repl = name if name else starts[0]
    for inner in execs:
        inner = [w.replace("{}", repl) for w in inner]
        if m := _eval_words(inner, None, [], ctx):
            return m
    return C.find_delete_match(words, ctx.temp_vars)


def _sql_client(
    words: list[str], cmd: Command | None, upstream: list[Command], ctx: Ctx
) -> RuleMatch | None:
    w0 = words[0]
    rest = words[1:]
    if w0 not in SQL_CLIENTS:
        need = SQL_SUBCOMMANDS.get(w0)
        if not need or not all(n in rest for n in need):
            return None
    parts = list(rest)
    if cmd is not None and cmd.stdin_text is not None:
        parts.append(ctx.expand(cmd.stdin_text))
    if m := sql_match(";\n".join(parts)):
        return m
    if upstream:
        out, _ = _produce(upstream, ctx)
        if out and (m := sql_match(out)):
            return m
    return None


def clean(text: str) -> str:
    return _FORMAT_CHARS.sub("", text)


def shell_match(cmd: str) -> RuleMatch | None:
    if len(cmd) > MAX_INPUT:
        return RuleMatch("too_long", "command too long to check", "medium")
    return Ctx().script(clean(cmd))
