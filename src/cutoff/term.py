"""Terminal helpers shared by the commands: display width, fitting lines into narrow
terminals, sparse progress lines on stderr, background waits that Ctrl-C can interrupt, and
argparse types and help formatting.

Output stays plain text. Nothing here uses color, cursor movement or carriage returns, so
``NO_COLOR``, ``TERM=dumb`` and pipes need no special case."""

from __future__ import annotations

import argparse
import math
import os
import re
import sys
import textwrap
import threading
import time
import unicodedata
from collections.abc import Callable, Iterable
from typing import Any, TextIO

COMPACT_BELOW = 80  # columns; narrower terminals get the compact layout
SAMPLE_ABOVE = 50  # rows; longer lists on a terminal are summarized
SAMPLE_ROWS = 10
KEEP_TAIL = 24  # cells kept from the end of an elided path
ELLIPSIS = "..."


def is_tty(stream: Any) -> bool:
    try:
        return bool(stream.isatty())
    except (AttributeError, ValueError, OSError):
        return False


def width(stream: TextIO | None = None) -> int:
    """Columns available on ``stream``: ``$COLUMNS`` when set, the terminal's width when the
    stream is a terminal, else 80."""
    stream = stream or sys.stdout
    env = os.environ.get("COLUMNS", "")
    if env.isdigit() and int(env) > 0:
        return int(env)
    if is_tty(stream):
        try:
            return os.get_terminal_size(stream.fileno()).columns or 80
        except (OSError, ValueError, AttributeError):
            pass
    return 80


def compact(stream: TextIO | None = None) -> bool:
    return width(stream) < COMPACT_BELOW


def sample(stream: TextIO | None, rows: int, details: bool) -> bool:
    """True when a list of ``rows`` should be summarized: a terminal, a long list, and no
    ``--details``. Pipes and files always get every row."""
    return not details and rows > SAMPLE_ABOVE and is_tty(stream or sys.stdout)


def plural(n: int, word: str, many: str | None = None) -> str:
    return f"{n} {word if n == 1 else (many or word + 's')}"


# display cells -------------------------------------------------------------------------------


def _cell(ch: str) -> int:
    if unicodedata.combining(ch) or unicodedata.category(ch) in ("Mn", "Me", "Cf"):
        return 0
    return 2 if unicodedata.east_asian_width(ch) in ("W", "F") else 1


def cells(text: str) -> int:
    return sum(_cell(ch) for ch in text)


def _clusters(text: str) -> list[str]:
    """Characters with their combining marks attached, so a cut never strands a mark."""
    out: list[str] = []
    for ch in text:
        if out and _cell(ch) == 0:
            out[-1] += ch
        else:
            out.append(ch)
    return out


def _take(clusters: Iterable[str], budget: int) -> list[str]:
    taken, used = [], 0
    for c in clusters:
        w = cells(c)
        if used + w > budget:
            break
        taken.append(c)
        used += w
    return taken


def elide_middle(text: str, limit: int, tail: int = KEEP_TAIL) -> str:
    """``text`` cut to ``limit`` cells by dropping the middle. The end of a path tells files
    apart, so at least ``tail`` cells of it are kept when the limit allows."""
    if cells(text) <= limit:
        return text
    room = limit - len(ELLIPSIS)
    if room <= 0:
        return ELLIPSIS[: max(limit, 0)]
    keep_tail = min(room, max(tail, room // 2))
    cl = _clusters(text)
    back = list(reversed(_take(reversed(cl), keep_tail)))
    front = _take(cl, room - cells("".join(back)))
    return "".join(front) + ELLIPSIS + "".join(back)


def _chunks(word: str, room: int) -> list[str]:
    """``word`` split into pieces of at most ``room`` cells, never inside a wide character
    or between a letter and its combining marks."""
    out: list[str] = []
    cl = _clusters(word)
    while cl:
        piece = _take(cl, room) or cl[:1]
        out.append("".join(piece))
        cl = cl[len(piece) :]
    return out


def wrap(
    text: str, limit: int, indent: str = "", hang: str | None = None, *, elide: bool = True
) -> list[str]:
    """Word-wrap ``text`` to ``limit`` cells. A word that cannot fit on a line of its own
    (a long path) is elided in the middle, or with ``elide=False`` split across lines."""
    hang = indent if hang is None else hang
    lines: list[str] = []
    cur = indent
    fresh = True
    for word in text.split():
        prefix = cur if fresh else cur + " "
        if cells(prefix + word) <= limit:
            cur, fresh = prefix + word, False
            continue
        if not fresh:
            lines.append(cur)
            cur, fresh = hang, True
        room = max(limit - cells(cur), 8)
        if elide:
            cur, fresh = cur + elide_middle(word, room), False
            continue
        pieces = _chunks(word, room)
        for piece in pieces[:-1]:
            lines.append(cur + piece)
            cur = hang
        cur, fresh = cur + pieces[-1], False
    if not fresh or not lines:
        lines.append(cur)
    return lines


def fit(lines: Iterable[str], limit: int, *, elide: bool = True) -> list[str]:
    """Each line at most ``limit`` cells: long lines wrap under their own indentation plus
    two spaces, and words too long for any line are elided in the middle (or split, with
    ``elide=False``)."""
    out: list[str] = []
    for line in lines:
        if cells(line) <= limit:
            out.append(line)
            continue
        lead = line[: len(line) - len(line.lstrip(" "))]
        out += wrap(line.strip(), limit, lead, lead + "  ", elide=elide)
    return out


def fit_text(text: str, limit: int, *, elide: bool = True) -> str:
    end = "\n" if text.endswith("\n") else ""
    return "\n".join(fit(text.splitlines(), limit, elide=elide)) + end


def emit(lines: Iterable[str], *, details: bool = False, stream: TextIO | None = None) -> None:
    """Print report lines on stdout. Below 80 columns they are fitted to the terminal; with
    ``details`` long values wrap instead of being shortened. Wide terminals, pipes and files
    get the lines unchanged."""
    stream = stream or sys.stdout
    lines = list(lines)
    if compact(stream):
        lines = fit(lines, width(stream), elide=not details)
    for line in lines:
        stream.write(line + "\n")


def say(text: str, stream: TextIO | None = None) -> None:
    """A message on stderr, wrapped to the terminal. Long words are split, not shortened,
    so paths and commands in a message stay complete."""
    stream = stream or sys.stderr
    lines = text.splitlines() or [""]
    if compact(stream):
        lines = fit(lines, width(stream), elide=False)
    stream.write("\n".join(lines) + "\n")
    stream.flush()


# progress and interruptible waits ------------------------------------------------------------


class Progress:
    """Sparse status lines on stderr while a long operation runs: a start line at once, a
    line when the reported state changes (not before 1 s, then at most once a second), and
    an elapsed-time line after 10 s without output (then at most every 10 s). Silent when the
    stream is not a terminal, so pipes and logs get only results."""

    def __init__(
        self,
        stream: TextIO | None = None,
        enabled: bool | None = None,
        clock: Callable[[], float] = time.monotonic,
    ):
        self.stream = stream or sys.stderr
        self.enabled = is_tty(self.stream) if enabled is None else enabled
        self.clock = clock
        self.t0 = self.last = clock()
        self.state: str | None = None
        self.shown: str | None = None

    def say(self, text: str) -> None:
        self.last = self.clock()
        if self.enabled:
            say(text, self.stream)

    def start(self, text: str) -> None:
        self.t0 = self.clock()
        self.say(text)

    def poll(self, state: str | None = None) -> None:
        now = self.clock()
        if state is not None:
            self.state = state
        if (
            self.state is not None
            and self.state != self.shown
            and now - self.t0 >= 1.0
            and now - self.last >= 1.0
        ):
            self.shown = self.state
            self.say(self.state)
        elif now - self.last >= 10.0:
            self.say(f"Still waiting: {int(now - self.t0)} s elapsed.")


def run_waiting(
    fn: Callable[[], Any],
    *,
    progress: Progress | None = None,
    state: Callable[[], str | None] | None = None,
    interval: float = 0.1,
) -> Any:
    """Run ``fn`` on a daemon thread and wait for it here. Ctrl-C raises KeyboardInterrupt in
    this thread at once instead of waiting for a stalled request; the worker is abandoned and
    does not hold up the process exit."""
    box: dict[str, Any] = {}

    def target() -> None:
        try:
            box["value"] = fn()
        except BaseException as e:  # handed back to the caller
            box["error"] = e

    worker = threading.Thread(target=target, name="cutoff-work", daemon=True)
    worker.start()
    while worker.is_alive():
        worker.join(interval)
        if progress is not None:
            progress.poll(state() if state else None)
    if "error" in box:
        raise box["error"]
    return box.get("value")


class Counter:
    """Thread-safe counts reported by worker threads."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.counts: dict[str, int] = {}

    def add(self, key: str, n: int = 1) -> None:
        with self._lock:
            self.counts[key] = self.counts.get(key, 0) + n

    def get(self, key: str) -> int:
        with self._lock:
            return self.counts.get(key, 0)


# argparse ------------------------------------------------------------------------------------


def _number(value: str, what: str, *, zero: bool = False) -> float:
    try:
        n = float(value)
    except ValueError:
        n = math.nan
    if not math.isfinite(n) or n < 0 or (n == 0 and not zero):
        bound = "0 or more" if zero else "greater than 0"
        raise argparse.ArgumentTypeError(f"enter a finite number of {what} {bound}")
    return n


def seconds(value: str) -> float:
    return _number(value, "seconds")


def seconds_or_zero(value: str) -> float:
    return _number(value, "seconds", zero=True)


def megabytes(value: str) -> float:
    return _number(value, "MB")


def count(value: str) -> int:
    try:
        n = int(value)
    except ValueError:
        n = 0
    if n < 1:
        raise argparse.ArgumentTypeError("enter a whole number, 1 or more")
    return n


def _tw(text: str, limit: int, **kw: str) -> list[str]:
    return textwrap.wrap(text, limit, break_on_hyphens=False, break_long_words=False, **kw)


_ENTRY = re.compile(r"^( +)(\S.*?)( {2,})(\S.*)$")


class HelpFormatter(argparse.RawDescriptionHelpFormatter):
    """Rewraps descriptions and epilogs to the terminal width. Paragraphs are refilled;
    indented ``NAME  description`` entries keep their layout, with long descriptions wrapped
    under themselves, or moved below the name when the terminal is too narrow. Example
    command lines are never broken."""

    def _fill_text(self, text: str, width: int, indent: str) -> str:
        out: list[str] = []
        prose: list[str] = []
        lines = text.splitlines()

        def flush() -> None:
            if prose:
                out.extend(_tw(" ".join(prose), width) or [""])
                prose.clear()

        i = 0
        while i < len(lines):
            line = lines[i].rstrip()
            i += 1
            if not line.strip():
                flush()
                out.append("")
            elif not line.startswith(" "):
                if line.endswith(":") and not prose:
                    out.append(line)
                else:
                    prose.append(line.strip())
            else:
                flush()
                m = _ENTRY.match(line)
                if m is None:
                    lead = line[: len(line) - len(line.lstrip(" "))]
                    if line.lstrip().startswith(("cutoff ", "$ ")) or cells(line) <= width:
                        out.append(line)
                    else:
                        out += wrap(line.strip(), width, lead, lead, elide=False)
                    continue
                lead, head, gap, desc = m.groups()
                col = len(lead) + len(head) + len(gap)
                while i < len(lines) and lines[i].strip() and not _ENTRY.match(lines[i]):
                    nxt = lines[i]
                    if len(nxt) - len(nxt.lstrip(" ")) < col:
                        break
                    desc += " " + nxt.strip()
                    i += 1
                out += self._entry(lead, head, gap, desc, width)
        flush()
        return "\n".join(indent + line if line else "" for line in out)

    @staticmethod
    def _entry(lead: str, head: str, gap: str, desc: str, width: int) -> list[str]:
        col = len(lead) + len(head) + len(gap)
        if cells(lead + head + gap + desc) <= width:
            return [lead + head + gap + desc]
        if col + 20 <= width:
            body = _tw(desc, width - col)
            return [lead + head + gap + body[0], *(" " * col + b for b in body[1:])]
        hang = " " * (len(lead) + 4)
        body = _tw(desc, width, initial_indent=hang, subsequent_indent=hang)
        return [lead + head, *body]


def all_parsers(parser: argparse.ArgumentParser) -> Iterable[argparse.ArgumentParser]:
    yield parser
    for action in parser._actions:
        if isinstance(action, argparse._SubParsersAction):
            for sub in action.choices.values():
                yield from all_parsers(sub)
