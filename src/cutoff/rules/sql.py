"""SQL, Redis and MongoDB statements that destroy data."""

from __future__ import annotations

import re

from cutoff.rules.match import RuleMatch

_TOKENS = re.compile(r"/\*|--|'|\"|\n")
_DROP = re.compile(r"\bDROP\s+(?:TEMPORARY\s+)?(TABLE|DATABASE|SCHEMA|KEYSPACE|COLLECTION)\b", re.I)
_TRUNCATE = re.compile(r"\bTRUNCATE\b(?:\s+TABLE)?(?:\s+ONLY)?\s+[\w.\"`\[]", re.I)
_DELETE = re.compile(r"\bDELETE\s+FROM\s+[\w.\"`\[\]]+", re.I)
_UPDATE = re.compile(r"\bUPDATE\s+(?:ONLY\s+)?[\w.\"`\[\]]+\s+SET\b", re.I)
_WHERE = re.compile(r"\bWHERE\b", re.I)
_TAUTOLOGY = re.compile(
    r"\s*\(?\s*(?:1\s*=\s*1|0\s*=\s*0|1\s*<>\s*0|true|1|not\s+false|(\w+)\s*=\s*\1"
    r"|'(\w*)'\s*=\s*'\2')\s*\)?\s*;?\s*",
    re.I,
)
_OR_TRUE = re.compile(r"\bOR\s+(?:1\s*=\s*1|true|'(\w*)'\s*=\s*'\1')", re.I)
_FLUSH = re.compile(r"\bFLUSHALL\b|\bFLUSHDB\b", re.I)
_MONGO = re.compile(
    r"\.\s*dropDatabase\s*\(|\.\s*drop\s*\(\s*\)|\.\s*(?:deleteMany|remove)\s*\(\s*\{\s*\}\s*\)"
)


def strip_sql(text: str) -> str:
    """Drop comments and the contents of string literals. Linear in the input."""
    out: list[str] = []
    i = 0
    n = len(text)
    while i < n:
        m = _TOKENS.search(text, i)
        if not m:
            out.append(text[i:])
            break
        out.append(text[i : m.start()])
        tok = m.group(0)
        j = m.end()
        if tok == "/*":
            k = text.find("*/", j)
            i = n if k < 0 else k + 2
            out.append(" ")
        elif tok == "--":
            k = text.find("\n", j)
            i = n if k < 0 else k
            out.append(" ")
        elif tok in ("'", '"'):
            k = j
            while True:
                k = text.find(tok, k)
                if k < 0 or not text.startswith(tok, k + 1):
                    break
                k += 2
            i = n if k < 0 else k + 1
            out.append(tok + tok)
        else:
            out.append(tok)
            i = j
    return "".join(out)


def _no_where(stmt: str, head: re.Match[str]) -> bool:
    w = _WHERE.search(stmt, head.end())
    if w is None:
        return True
    clause = stmt[w.end() : w.end() + 200]
    return bool(_TAUTOLOGY.fullmatch(clause) or _OR_TRUE.search(clause))


def sql_match(text: str) -> RuleMatch | None:
    raw = text
    text = strip_sql(text)
    if m := _DROP.search(text):
        return RuleMatch("sql_drop", f"DROP {m.group(1).upper()}")
    if _TRUNCATE.search(text):
        return RuleMatch("sql_truncate", "TRUNCATE removes every row")
    for stmt in text.split(";"):
        if (m := _DELETE.search(stmt)) and _no_where(stmt, m):
            return RuleMatch("sql_delete_no_where", "DELETE FROM without WHERE removes every row")
        if (m := _UPDATE.search(stmt)) and _no_where(stmt, m):
            return RuleMatch(
                "sql_update_no_where", "UPDATE without WHERE rewrites every row", "medium"
            )
    if _FLUSH.search(text):
        return RuleMatch("redis_flush", "FLUSHALL/FLUSHDB clears the datastore")
    if _MONGO.search(raw):
        return RuleMatch("mongo_drop", "MongoDB drop or delete of every document")
    return None
