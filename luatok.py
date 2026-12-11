"""Minimal Lua/Luau lexer shared by deob_live and tools/.

Only what block matching and call rewriting need: strings (short and long
bracket), comments (line and long bracket), words, numbers, punctuation.
Offsets are into the original text, so callers can splice safely.
"""
from __future__ import annotations

import re
from typing import Iterator

OPENERS = {"function", "if", "do", "repeat"}   # for/while open through their `do`
CLOSERS = {"end", "until"}

_LONG_OPEN = re.compile(r"\[(=*)\[")


def _long_bracket_end(src: str, i: int) -> int:
    """If a long bracket opens at i, return the offset just past its close, else -1."""
    m = _LONG_OPEN.match(src, i)
    if not m:
        return -1
    close = "]" + m.group(1) + "]"
    j = src.find(close, m.end())
    return len(src) if j < 0 else j + len(close)


def _short_string_end(src: str, i: int) -> int:
    q, j, n = src[i], i + 1, len(src)
    while j < n:
        c = src[j]
        if c == "\\":
            j += 2
            continue
        if c == q or c == "\n":
            return j + 1
        j += 1
    return n


def tokens(src: str, start: int = 0) -> Iterator[tuple[str, str, int, int]]:
    """Yield (kind, text, start, end). Comment text is not returned."""
    i, n = start, len(src)
    while i < n:
        c = src[i]
        if c in " \t\r\n":
            i += 1
            continue
        if c in "\"'`":
            j = _short_string_end(src, i)
            yield "string", src[i:j], i, j
            i = j
            continue
        if c == "[":
            j = _long_bracket_end(src, i)
            if j > 0:
                yield "string", src[i:j], i, j
                i = j
                continue
        if c == "-" and src.startswith("--", i):
            j = _long_bracket_end(src, i + 2)
            if j < 0:
                j = src.find("\n", i)
                j = n if j < 0 else j
            yield "comment", "", i, j
            i = j
            continue
        if c.isalpha() or c == "_":
            j = i + 1
            while j < n and (src[j].isalnum() or src[j] == "_"):
                j += 1
            yield "word", src[i:j], i, j
            i = j
            continue
        if c.isdigit() or (c == "." and i + 1 < n and src[i + 1].isdigit()):
            hexa = src.startswith(("0x", "0X"), i)
            exp = "pP" if hexa else "eE"
            j = i + 1
            while j < n:
                d = src[j]
                if d.isalnum() or d in "._" or (d in "+-" and src[j - 1] in exp):
                    j += 1
                else:
                    break
            yield "number", src[i:j], i, j
            i = j
            continue
        yield "punct", c, i, i + 1
        i += 1


def block_end(src: str, open_pos: int) -> int:
    """Offset just past the block whose opener keyword starts at open_pos, or -1."""
    depth = 0
    for kind, text, _s, e in tokens(src, open_pos):
        if kind != "word":
            continue
        if text in OPENERS:
            depth += 1
        elif text in CLOSERS:
            depth -= 1
            if depth == 0:
                return e
    return -1


def paren_end(src: str, open_paren: int) -> int:
    """Offset just past the bracket that closes the one at open_paren, or -1."""
    depth = 0
    for kind, text, _s, e in tokens(src, open_paren):
        if kind != "punct":
            continue
        if text in "([{":
            depth += 1
        elif text in ")]}":
            depth -= 1
            if depth == 0:
                return e
    return -1


def block_spans(toks: list[tuple[str, str, int, int]]) -> dict[int, int]:
    """Map each opener token's start offset to the end offset of its block, in one pass."""
    stack: list[int] = []
    spans: dict[int, int] = {}
    for kind, text, s, e in toks:
        if kind != "word":
            continue
        if text in OPENERS:
            stack.append(s)
        elif text in CLOSERS and stack:
            spans[stack.pop()] = e
    return spans
