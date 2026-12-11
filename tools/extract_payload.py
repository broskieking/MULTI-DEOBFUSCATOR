#!/usr/bin/env python3
# --discord.gg/Nkkq33F8GY--
"""Extract a Lua function definition, or a string literal passed to a call.

    python tools/extract_payload.py target.lua NAME            print function NAME
    python tools/extract_payload.py target.lua NAME --call 0   print 1st literal passed to NAME(

Lexing (strings, long brackets, comments) is shared with deob_live via luatok.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from luatok import block_end, tokens  # noqa: E402


def find_function(src: str, name: str) -> tuple[int, int] | None:
    """(start, end) of `[local] function NAME(`, including the `local`."""
    toks = [t for t in tokens(src) if t[0] != "comment"]
    for i in range(len(toks) - 2):
        if toks[i][:2] == ("word", "function") and toks[i + 1][1] == name and toks[i + 2][1] == "(":
            start = toks[i - 1][2] if i and toks[i - 1][:2] == ("word", "local") else toks[i][2]
            end = block_end(src, toks[i][2])
            return (start, end) if end > 0 else None
    return None


def find_call_literal(src: str, fn: str, occurrence: int = 0) -> tuple[str, int] | None:
    """(literal body, offset of the literal) for the Nth `fn("...")` call."""
    toks = [t for t in tokens(src) if t[0] != "comment"]
    seen = 0
    for i in range(len(toks) - 2):
        if toks[i][:2] != ("word", fn) or toks[i + 1][1] != "(" or toks[i + 2][0] != "string":
            continue
        if i and toks[i - 1][1] in (".", ":", "function"):
            continue
        if seen == occurrence:
            lit = toks[i + 2][1]
            if lit[0] in "\"'`":
                body = lit[1:-1]
            else:                                   # [==[ long ]==]
                level = lit.index("[", 1) + 1
                body = lit[level:-level]
            return body, toks[i + 2][2]
        seen += 1
    return None


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("file")
    ap.add_argument("name")
    ap.add_argument("--call", type=int, metavar="N",
                    help="print the Nth string literal passed to NAME instead")
    ap.add_argument("--max", type=int, default=1500, help="truncate output (0 = no limit)")
    args = ap.parse_args(argv)

    src = Path(args.file).read_text(encoding="latin-1")
    if args.call is not None:
        hit = find_call_literal(src, args.name, args.call)
        if hit is None:
            print(f"no call #{args.call} of {args.name}(\"...\")", file=sys.stderr)
            return 1
        body, at = hit
        print(f"offset {at} len {len(body)}")
        print(body[:args.max] if args.max else body)
        return 0

    span = find_function(src, args.name)
    if span is None:
        print(f"function {args.name} not found", file=sys.stderr)
        return 1
    text = src[span[0]:span[1]]
    print(f"span {span} len {len(text)}")
    print(text[:args.max] if args.max else text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
