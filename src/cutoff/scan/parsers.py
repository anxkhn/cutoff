"""Tolerant readers for the config formats agents use, plus a small path syntax
("a.b[0][\"c.d\"]") that the scanner writes into ``SecretRef.locator`` and
``cutoff.secrets.resolve_ref`` reads back."""

from __future__ import annotations

import json
import re
import tomllib
from collections.abc import Iterator
from typing import Any

import yaml

from cutoff.models import json_depth_exceeds

_BARE_KEY = re.compile(r"[A-Za-z0-9_\-$@:]+")
_SEGMENT = re.compile(r'\.?([A-Za-z0-9_\-$@:]+)|\[(\d+)\]|\[("(?:[^"\\]|\\.)*")\]')


def strip_jsonc(text: str) -> str:
    """Remove // and /* */ comments and trailing commas, leaving strings intact."""
    out: list[str] = []
    i, n = 0, len(text)
    in_str = False
    while i < n:
        c = text[i]
        if in_str:
            out.append(c)
            if c == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if c == '"':
                in_str = False
            i += 1
            continue
        if c == '"':
            in_str = True
            out.append(c)
            i += 1
        elif text.startswith("//", i):
            while i < n and text[i] != "\n":
                i += 1
        elif text.startswith("/*", i):
            j = text.find("*/", i + 2)
            i = n if j < 0 else j + 2
        else:
            out.append(c)
            i += 1
    return _strip_trailing_commas("".join(out))


def _strip_trailing_commas(s: str) -> str:
    out: list[str] = []
    in_str = False
    i = 0
    while i < len(s):
        c = s[i]
        if in_str:
            out.append(c)
            if c == "\\" and i + 1 < len(s):
                out.append(s[i + 1])
                i += 2
                continue
            if c == '"':
                in_str = False
        elif c == '"':
            in_str = True
            out.append(c)
        elif c == ",":
            j = i + 1
            while j < len(s) and s[j] in " \t\r\n":
                j += 1
            if j >= len(s) or s[j] not in "}]":
                out.append(c)
        else:
            out.append(c)
        i += 1
    return "".join(out)


MAX_JSON_DEPTH = 256


def load_json(text: str) -> Any:
    text = text.removeprefix("\ufeff")
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        data = json.loads(strip_jsonc(text))
    if json_depth_exceeds(data, MAX_JSON_DEPTH):
        raise ValueError(f"JSON nests deeper than {MAX_JSON_DEPTH} levels")
    return data


def load_yaml(text: str) -> Any:
    return yaml.safe_load(text)


def load_toml(text: str) -> Any:
    return tomllib.loads(text)


def load_structured(text: str, fmt: str) -> Any:
    text = text.removeprefix("\ufeff")
    if fmt == "json":
        return load_json(text)
    if fmt == "yaml":
        return load_yaml(text)
    if fmt == "toml":
        return load_toml(text)
    raise ValueError(f"unknown format {fmt}")


def _unquote(v: str) -> str:
    v = v.strip()
    if len(v) >= 2 and v[0] == v[-1] and v[0] in "'\"":
        return v[1:-1]
    if " #" in v:
        v = v.split(" #", 1)[0].rstrip()
    return v


def parse_env(text: str) -> Iterator[tuple[str, str, int]]:
    """Yield (key, value, line_number) for KEY=VALUE lines, with optional ``export``."""
    for lineno, line in enumerate(text.removeprefix("\ufeff").splitlines(), 1):
        s = line.strip()
        if not s or s.startswith("#") or "=" not in s:
            continue
        if s.startswith("export "):
            s = s[7:].lstrip()
        key, _, value = s.partition("=")
        key = key.strip()
        if not key or " " in key:
            continue
        yield key, _unquote(value), lineno


def env_lookup(text: str, key: str) -> str | None:
    found = None
    for k, v, _ in parse_env(text):
        if k == key:
            found = v
    return found


def format_path(segments: list[str | int]) -> str:
    out = []
    for s in segments:
        if isinstance(s, int):
            out.append(f"[{s}]")
        elif _BARE_KEY.fullmatch(s):
            out.append(f".{s}" if out else s)
        else:
            out.append(f"[{json.dumps(s)}]")
    return "".join(out)


def parse_path(path: str) -> list[str | int]:
    segs: list[str | int] = []
    pos = 0
    while pos < len(path):
        m = _SEGMENT.match(path, pos)
        if not m or m.end() == pos:
            raise ValueError(f"bad path {path!r}")
        if m.group(1) is not None:
            segs.append(m.group(1))
        elif m.group(2) is not None:
            segs.append(int(m.group(2)))
        else:
            segs.append(json.loads(m.group(3)))
        pos = m.end()
    return segs


def get_path(obj: Any, path: str) -> Any:
    for seg in parse_path(path):
        if isinstance(seg, int):
            if not isinstance(obj, list) or seg >= len(obj):
                return None
            obj = obj[seg]
        else:
            if not isinstance(obj, dict):
                return None
            if seg in obj:
                obj = obj[seg]
                continue
            # YAML/TOML keys that are not strings (1:, true:) were written as str(key)
            hit = [v for k, v in obj.items() if not isinstance(k, str) and str(k) == seg]
            if not hit:
                return None
            obj = hit[0]
    return obj


def walk_strings(
    obj: Any, prefix: list[str | int] | None = None, _seen: set[int] | None = None
) -> Iterator[tuple[list[str | int], str]]:
    """Yield (segments, value) for every string leaf in a JSON/YAML/TOML tree.

    YAML aliases share one object between many places; each container is visited once, so
    an alias bomb ("billion laughs") costs as much as its source text."""
    prefix = prefix or []
    seen = set() if _seen is None else _seen
    if isinstance(obj, (dict, list)):
        if id(obj) in seen:
            return
        seen.add(id(obj))
    if isinstance(obj, dict):
        for k, v in obj.items():
            yield from walk_strings(v, prefix + [str(k)], seen)
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            yield from walk_strings(v, prefix + [i], seen)
    elif isinstance(obj, str):
        yield prefix, obj
