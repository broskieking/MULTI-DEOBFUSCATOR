#!/usr/bin/env python3
# --discord.gg/Nkkq33F8GY--
"""deob_live - recover constants and strings from layered LuaU VM protectors.

The samples this targets are generated as one enormous statement: an alias
header, a base-N constant-pool decoder, a stream-cipher string decryptor, then
the VM itself. All of that plaintext is built at load time, so instead of
guessing the cipher this executes the loader and records what it decrypts.

How it works
------------
1. every call to a locally defined function whose first argument is a long
   string literal -- `dec("<cipher>", seed)` -- is wrapped in a recorder, so
   the plaintext the decryptors, pool builders and blob decoders return is
   captured without reversing them;
2. the target is replayed inside `local function __replay(...)` in a real LuaU
   runtime (luau), so `buffer`, `bit32` and the stream ciphers behave exactly
   as they do in Roblox;
3. the replay stops at the first thing that needs a real Roblox API -- and by
   then the loader has already handed us its constants;
4. everything captured is written out: plaintext strings, decoded blobs, and the
   first bytes of any binary payload (bytecode detection included).

    python deob_live.py target.lua --out out_live
    python deob_live.py target.lua --stubs --timeout 180   # go past game/Enum use
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

HOME = Path(__file__).resolve().parent
sys.path.insert(0, str(HOME))
from luatok import block_spans, paren_end, tokens  # noqa: E402

EXE = ".exe" if os.name == "nt" else ""
# Source files are handled as latin-1 end to end: every byte maps to one char,
# so ciphertext literals with raw high bytes reach luau unchanged.
SRC_ENCODING = "latin-1"


def luau_path() -> Path:
    env = os.environ.get("LUAU")
    if env:
        return Path(env)
    local = HOME / "_tools" / "luau" / f"luau{EXE}"
    if local.is_file():
        return local
    found = shutil.which("luau")
    return Path(found) if found else local


def find_local_functions(src: str) -> list[tuple[str, int, int]]:
    """(name, start, end) for every `local function NAME(` definition outside strings/comments."""
    toks = [t for t in tokens(src) if t[0] != "comment"]
    spans = block_spans(toks)
    out = []
    for i in range(len(toks) - 2):
        a, b, c = toks[i], toks[i + 1], toks[i + 2]
        if a[:2] == ("word", "local") and b[:2] == ("word", "function") and c[0] == "word":
            end = spans.get(b[2], -1)
            if end > 0:
                out.append((c[1], a[2], end))
    return out


PRELUDE = r"""
local __realbuf = buffer
local function __hex(s)
  local t = table.create(#s)
  for i = 1, #s do t[i] = string.format("%02x", string.byte(s, i)) end
  return table.concat(t)
end
local __seen = {}
local __CAP = 900000   -- bytes per value; enough for the largest payload in these builds
local function __dump(name, v)
  local tv = type(v)
  local key
  if tv == "string" then
    key = name .. ":" .. #v
    if __seen[key] then return end
    __seen[key] = true
    print(string.format("@@V %s string %d %s", name, #v, __hex(string.sub(v, 1, __CAP))))
  elseif tv == "buffer" then
    local n = __realbuf.len(v)
    key = name .. ":" .. n
    if __seen[key] then return end
    __seen[key] = true
    print(string.format("@@V %s buffer %d %s", name, n, __hex(__realbuf.readstring(v, 0, math.min(n, __CAP)))))
  elseif tv == "table" then
    local n = 0
    for _ in pairs(v) do n += 1 end
    key = name .. ":" .. n
    if __seen[key] then return end
    __seen[key] = true
    print(string.format("@@V %s table %d", name, n))
  elseif tv == "number" or tv == "boolean" then
    print(string.format("@@V %s value %s", name, tostring(v)))
  end
end
local function __rec(name, ...)
  if select("#", ...) > 0 then __dump(name, ...) end
  return ...
end
"""

STUBS = r"""
local __stubcache = {}
local function __mkstub(name, depth)
  depth = depth or 0
  if depth > 6 then return 0 end
  local cached = __stubcache[name]
  if cached then return cached end
  local t = {}
  local mt = {}
  mt.__index = function(_, k) return __mkstub(name .. "." .. tostring(k), depth + 1) end
  mt.__newindex = function() end
  mt.__call = function() return __mkstub(name .. "()") end
  mt.__tostring = function() return name end
  mt.__len = function() return 0 end
  mt.__add = function() return 0 end
  mt.__sub = function() return 0 end
  mt.__mul = function() return 1 end
  mt.__div = function() return 1 end
  mt.__mod = function() return 0 end
  mt.__pow = function() return 0 end
  mt.__unm = function() return 0 end
  mt.__concat = function(a, b) return tostring(a) .. tostring(b) end
  mt.__eq = function() return false end
  mt.__lt = function() return false end
  mt.__le = function() return false end
  setmetatable(t, mt)
  __stubcache[name] = t
  return t
end
local game = __mkstub("game")
local workspace = __mkstub("workspace")
local script = __mkstub("script")
local Instance = __mkstub("Instance")
local Vector3 = __mkstub("Vector3")
local Vector2 = __mkstub("Vector2")
local Vector3int16 = __mkstub("Vector3int16")
local CFrame = __mkstub("CFrame")
local Color3 = __mkstub("Color3")
local BrickColor = __mkstub("BrickColor")
local UDim = __mkstub("UDim")
local UDim2 = __mkstub("UDim2")
local Ray = __mkstub("Ray")
local Rect = __mkstub("Rect")
local Region3 = __mkstub("Region3")
local NumberRange = __mkstub("NumberRange")
local NumberSequence = __mkstub("NumberSequence")
local NumberSequenceKeypoint = __mkstub("NumberSequenceKeypoint")
local ColorSequence = __mkstub("ColorSequence")
local ColorSequenceKeypoint = __mkstub("ColorSequenceKeypoint")
local TweenInfo = __mkstub("TweenInfo")
local Enum = __mkstub("Enum")
local Axes = __mkstub("Axes")
local Faces = __mkstub("Faces")
local PhysicalProperties = __mkstub("PhysicalProperties")
local Random = __mkstub("Random")
local DateTime = __mkstub("DateTime")
local Font = __mkstub("Font")
local Path2DControlPoint = __mkstub("Path2DControlPoint")
local CatalogSearchParams = __mkstub("CatalogSearchParams")
local task = { spawn = function(f, ...) return f(...) end,
               defer = function(f, ...) return f(...) end,
               delay = function() end, wait = function() end, cancel = function() end }
local wait = function() return 0 end
local spawn = function(f, ...) return f(...) end
local delay = function() end
local tick = function() return 0 end
local time = function() return 0 end
"""


MIN_LITERAL = 8   # shorter first arguments are not worth recording as ciphertext


def wrap_decryptor_calls(src: str) -> tuple[str, int]:
    """Turn `dec("<cipher>", seed)` into `__rec("dec", dec("<cipher>", seed))`.

    Only plain calls (not `a.dec(` / `a:dec(`) to a locally defined function
    whose first argument is a string literal long enough to be a ciphertext are
    touched. Strings and comments are lexed, never matched by accident.
    Outermost calls win, so a decryptor that feeds a decoder is recorded once
    with its final value.
    """
    toks = [t for t in tokens(src) if t[0] != "comment"]
    defined = {name for name, _s, _e in find_local_functions(src)}
    spans: list[tuple[int, int, str]] = []
    for i in range(len(toks) - 2):
        kind, name, start, _ = toks[i]
        if kind != "word" or name not in defined:
            continue
        if i and toks[i - 1][1] in (".", ":", "function"):
            continue
        if toks[i + 1][1] != "(" or toks[i + 2][0] != "string":
            continue
        lit = toks[i + 2][1]
        body = lit[1:-1] if lit[0] in "\"'`" else lit
        if len(body) < MIN_LITERAL:
            continue
        end = paren_end(src, toks[i + 1][2])
        if end > 0:
            spans.append((start, end, name))

    spans.sort()
    outer: list[tuple[int, int, str]] = []
    for start, end, name in spans:
        if outer and start < outer[-1][1]:
            continue
        outer.append((start, end, name))

    out, cursor = [], 0
    for start, end, name in outer:
        out.append(src[cursor:start])
        out.append(f'__rec("{name}", ' + src[start:end] + ")")
        cursor = end
    out.append(src[cursor:])
    return "".join(out), len(outer)


def build_harness(src: str, stubs: bool) -> tuple[str, int]:
    """Instrumented source: prelude, optional stubs, target inside a pcall'd function.

    The target usually ends in `return ...`, so nothing may follow it at top
    level; wrapping it in a function body keeps that legal and lets the replay
    report the error that stopped it.
    """
    if src.startswith("#"):
        src = "--" + src                      # shebang line
    wrapped, count = wrap_decryptor_calls(src)
    parts = [PRELUDE]
    if stubs:
        parts.append(STUBS)
    parts.append("local function __replay(...)\n" + wrapped + "\nend")
    parts.append("local __ok, __err = pcall(__replay)\n"
                 'if not __ok then print("@@ERR " .. (string.gsub(tostring(__err), "\\n", " "))) end')
    return "\n".join(parts), count


def run_luau(code: str, path: Path, timeout: float) -> tuple[int, str, str]:
    path.write_text(code, encoding=SRC_ENCODING, errors="replace", newline="\n")
    try:
        proc = subprocess.run([str(luau_path()), str(path)], capture_output=True,
                              timeout=timeout)
        return proc.returncode, _text(proc.stdout), _text(proc.stderr)
    except subprocess.TimeoutExpired as exc:
        return -9, _text(exc.stdout), _text(exc.stderr) + f"\n[timeout after {timeout}s]"


def _text(data) -> str:
    if not data:
        return ""
    return data if isinstance(data, str) else data.decode("utf-8", "replace")


def decode_text(data: bytes) -> str:
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return data.decode("latin-1")


_LUA_ESC = {"\\": "\\\\", '"': '\\"', "\n": "\\n", "\r": "\\r", "\t": "\\t"}


def lua_quote(text: str) -> str:
    """A double-quoted Lua literal that round-trips any text."""
    out = []
    for ch in text:
        if ch in _LUA_ESC:
            out.append(_LUA_ESC[ch])
        elif ord(ch) < 32 or ord(ch) == 127:
            out.append(f"\\{ord(ch):03d}")
        else:
            out.append(ch)
    return '"' + "".join(out) + '"'


def oneline(text: str) -> str:
    return (text.replace("\\", "\\\\").replace("\n", "\\n")
            .replace("\r", "\\r").replace("\t", "\\t"))


PRINTABLE = set(range(32, 127)) | {9, 10, 13}


def printable_ratio(data: bytes) -> float:
    return sum(1 for b in data if b in PRINTABLE) / len(data) if data else 0.0


def looks_bytecode(data: bytes) -> bool:
    if data[:4] == b"\x1bLua":                       # PUC Lua 5.x
        return True
    if len(data) > 8 and 3 <= data[0] <= 6 and printable_ratio(data) < 0.5:
        return True                                  # Luau: version byte, then tables
    return len(data) > 2 and data[0] < 9 and data[1] < 32 and printable_ratio(data) < 0.2


def parse_values(stdout: str) -> tuple[list[tuple[str, str, bytes]], str]:
    values: list[tuple[str, str, bytes]] = []
    error = ""
    for line in stdout.splitlines():
        if line.startswith("@@V "):
            parts = line.split(" ", 3)
            if len(parts) < 4:
                continue
            name, kind, payload = parts[1], parts[2], parts[3]
            if kind in ("string", "buffer"):
                _size, _, hexs = payload.partition(" ")
                try:
                    values.append((name, kind, bytes.fromhex(hexs)))
                except ValueError:
                    pass
            elif kind in ("table", "value"):
                values.append((name, kind, payload.encode("utf-8", "replace")))
        elif line.startswith("@@ERR "):
            error = line[6:]
    return values, error


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")
    ap = argparse.ArgumentParser(prog="deob_live", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("file")
    ap.add_argument("--out", default=str(HOME / "out_live"))
    ap.add_argument("--flat", action="store_true",
                    help="write straight into --out instead of --out/<stem>")
    ap.add_argument("--stubs", action="store_true",
                    help="keep the replay alive past Roblox API calls")
    ap.add_argument("--timeout", type=float, default=180.0)
    ap.add_argument("--no-blobs", action="store_true", help="skip binary payload dumps")
    ap.add_argument("--keep-harness", action="store_true",
                    help="keep the generated .luau harness in work/")
    ap.add_argument("--quiet", action="store_true")
    args = ap.parse_args(argv)

    luau = luau_path()
    if not luau.is_file():
        print(f"luau runtime not found at {luau}\n"
              "run `python deob.py setup` once, or point the LUAU env var at the luau binary",
              file=sys.stderr)
        return 3

    src_path = Path(args.file)
    if not src_path.is_file():
        print(f"no such file: {src_path}", file=sys.stderr)
        return 2
    src = src_path.read_text(encoding=SRC_ENCODING)
    outdir = Path(args.out) if args.flat else Path(args.out) / src_path.stem
    outdir.mkdir(parents=True, exist_ok=True)

    funcs = find_local_functions(src)
    if not funcs:
        print("no local function definitions found - not this protector's shape", file=sys.stderr)
        return 2

    code, wrapped = build_harness(src, args.stubs)
    work = HOME / "work"
    work.mkdir(exist_ok=True)
    harness = work / f"_live_{src_path.stem}_{os.getpid()}.luau"
    try:
        rc, stdout, stderr = run_luau(code, harness, args.timeout)
    finally:
        if not args.keep_harness:
            harness.unlink(missing_ok=True)

    values, error = parse_values(stdout)
    if not error:
        error = "\n".join(stderr.strip().splitlines()[:4])

    strings = [(n, d) for n, k, d in values if k in ("string", "buffer") and len(d) >= 2]
    is_blob = [len(d) >= 48 and printable_ratio(d) < 0.8 for _n, d in strings]
    blobs = [s for s, b in zip(strings, is_blob) if b]
    plain = [s for s, b in zip(strings, is_blob) if not b]

    manifest = []
    if not args.no_blobs and blobs:
        (outdir / "blobs").mkdir(exist_ok=True)
        for i, (name, data) in enumerate(blobs):
            safe = re.sub(r"\W+", "_", name) or "blob"
            path = outdir / "blobs" / f"{i:03d}_{safe}.bin"
            path.write_bytes(data)
            manifest.append({"name": name, "file": path.name, "size": len(data),
                             "printable": round(printable_ratio(data), 3),
                             "bytecode": looks_bytecode(data), "head": data[:48].hex(" ")})

    seen: set[bytes] = set()
    recovered: list[tuple[str, str]] = []
    for name, data in plain:
        if data in seen:
            continue
        seen.add(data)
        recovered.append((name, decode_text(data)))

    (outdir / "strings.txt").write_text(
        "".join(f"{n}\t{oneline(t)}\n" for n, t in recovered), encoding="utf-8")
    (outdir / "recovered_strings.lua").write_text(
        f"-- deob_live: plaintext recovered from {src_path.name}\n"
        "-- every entry is a string the loader decrypted at load time\n"
        "return {\n"
        + "".join(f"  [{i}] = {lua_quote(t)}, -- {n}\n" for i, (n, t) in enumerate(recovered, 1))
        + "}\n",
        encoding="utf-8")
    (outdir / "values.txt").write_text(
        "".join(f"{n}\t{k}\t{len(d)}\t{decode_text(d)[:120]!r}\n" for n, k, d in values),
        encoding="utf-8")
    (outdir / "blobs.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")

    report = {
        "input": str(src_path),
        "bytes": len(src),
        "hooks": len(funcs),
        "recorded_calls": wrapped,
        "values": len(values),
        "strings": len(recovered),
        "blobs": len(manifest),
        "stubs": args.stubs,
        "exit": rc,
        "error": error,
    }
    (outdir / "report.json").write_text(json.dumps(report, indent=2), encoding="utf-8")

    if not args.quiet:
        print(f"file      : {src_path}")
        print(f"functions : {len(funcs)} defined, {wrapped} calls recorded")
        print(f"values    : {len(values)}")
        print(f"strings   : {len(recovered)} unique plaintext")
        print(f"blobs     : {len(manifest)} binary payloads")
        if error:
            print(f"stopped   : {error.splitlines()[0][:140]}")
        print(f"output    : {outdir}")
        if recovered:
            print()
            print("plaintext recovered:")
            for name, text in recovered[:40]:
                print(f"    {name}\t{oneline(text)[:110]}")
        if manifest:
            print()
            print("binary payloads:")
            for m in manifest[:10]:
                flag = "bytecode" if m["bytecode"] else "binary  "
                print(f"    {m['file']:<34} {m['size']:>8}B {flag} {m['head'][:40]}")
    # 4 = it ran but nothing came out; deob.py must not report that as `ok`
    return 0 if (recovered or manifest) else 4


if __name__ == "__main__":
    sys.exit(main())
