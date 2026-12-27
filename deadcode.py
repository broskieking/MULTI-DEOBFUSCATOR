"""Drop `error("devirt: ...")` markers that sit in code which can never run.

Luraph's anti-tamper trap is a function that ends in `while true do end` (and
helpers that call it last). The lifter cannot see that such a call never
returns, keeps lifting the code after it and fails there - so a result carries
`error("devirt: ...")` markers in dead code, and gets reported as partial for
blocks that were never part of the script. This pass finds those functions
and removes the markers that follow a call to one inside the same block.

Only markers go: the statements around them stay, and a marker is dropped only
when a statement-level call to a never-returning function precedes it at the
same or a lower nesting depth of the same block.
"""
from __future__ import annotations

import re

DEF = re.compile(r"^(\t*)(?:local\s+function\s+([A-Za-z_]\w*)\s*\(|([A-Za-z_][\w.]*)\s*=\s*function\s*\()")
CALL = re.compile(r"^(\t*)([A-Za-z_][\w.]*)\((.*)\)\s*;?\s*$")
MARKER = re.compile(r'^\t*error\("devirt:[^\n]*\)\s*$')
OPENERS = re.compile(r"^\t*(?:else|elseif\b|end\b|until\b)")


def _indent(line: str) -> int:
    return len(line) - len(line.lstrip("\t"))


def _bodies(lines: list[str]) -> dict[str, list[str]]:
    """name -> the body's own statements (lines one tab deeper than the definition)."""
    out: dict[str, list[str]] = {}
    for i, line in enumerate(lines):
        m = DEF.match(line)
        if not m:
            continue
        name = m.group(2) or m.group(3)
        depth = len(m.group(1))
        body = []
        for nxt in lines[i + 1:]:
            if not nxt.strip():
                continue
            d = _indent(nxt)
            if d <= depth:
                if d == depth and nxt.strip() == "end":
                    break
                body = None
                break
            if d == depth + 1:
                body.append(nxt.strip())
            elif body and body[-1] == "while true do":
                body.append("<loop body>")    # the loop has a body: it may break out
        if body and name not in out:
            out[name] = body
        elif body and out.get(name) != body:
            out[name] = []          # two different definitions: trust neither
    return out


def never_return(lines: list[str]) -> set[str]:
    bodies = _bodies(lines)
    hang = {n for n, b in bodies.items() if len(b) >= 2 and b[-2:] == ["while true do", "end"]}
    grew = True
    while grew:
        grew = False
        for n, b in bodies.items():
            if n in hang or not b:
                continue
            m = CALL.match(b[-1])
            if m and m.group(2) in hang:
                hang.add(n)
                grew = True
    return hang


def prune(text: str) -> tuple[str, int]:
    if 'error("devirt:' not in text:
        return text, 0
    lines = text.split("\n")
    hang = never_return(lines)
    if not hang:
        return text, 0
    keep, dropped, dead_at = [], 0, None
    for line in lines:
        if dead_at is not None and line.strip():
            d = _indent(line)
            if d < dead_at or (d == dead_at and OPENERS.match(line)):
                dead_at = None
        if dead_at is not None and MARKER.match(line):
            dropped += 1
            continue
        keep.append(line)
        m = CALL.match(line)
        if dead_at is None and m and m.group(2) in hang:
            dead_at = len(m.group(1))
    return ("\n".join(keep), dropped) if dropped else (text, 0)


def prune_file(path) -> int:
    from pathlib import Path
    p = Path(path)
    try:
        text = p.read_text(encoding="utf-8", errors="surrogateescape")
    except OSError:
        return 0
    new, n = prune(text)
    if n:
        p.write_text(new, encoding="utf-8", errors="surrogateescape", newline="\n")
    return n
