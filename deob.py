#!/usr/bin/env python3
# --discord.gg/Nkkq33F8GY--
"""deob - one front-end over every bundled Lua deobfuscator.

    python deob.py list                      what is installed, what is ready
    python deob.py detect <file.lua>         fingerprint the obfuscator
    python deob.py run <file.lua>            auto-detect, run the matching engine
    python deob.py run <file.lua> --all      run every engine, keep every dump
    python deob.py run <file.lua> -e hercules -o clean.lua
    python deob.py doctor                    what is missing, and why
    python deob.py setup                     fetch luau, build the .NET / native engines
    python deob.py build                     build the .NET / native engines
    python deob.py selftest                  each engine against its own samples
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path

if str(Path(__file__).resolve().parent) not in sys.path:
    sys.path.append(str(Path(__file__).resolve().parent))
import deadcode  # noqa: E402  (sibling module: dead-code marker pruning)

HOME = Path(__file__).resolve().parent
VENDOR = HOME / "_engines"
OUTDIR = HOME / "out"
BUILD = HOME / "_build"

TEXT_EXT = {".lua", ".luau", ".luac", ".txt"}
PY = sys.executable or "python"



@dataclass
class Engine:
    key: str
    name: str
    target: str
    kind: str                       # py | node | dotnet | native (compiled binary)
    root: str                       # relative to _engines
    entry: str                      # relative to root
    args: list[str]                 # {in} {out} {outdir} placeholders
    ext: str = ".lua"
    # (regex, label) or (regex, label, weight). Hard signatures (banners, blob
    # headers) should weigh 3; structural guesses default to 1.
    markers: list[tuple] = field(default_factory=list)
    requires: tuple[str, ...] = ()
    env: dict[str, str] = field(default_factory=dict)
    fallback_args: list[str] | None = None
    needs_luau: bool = False
    build_dir: str = ""             # native: cargo project inside root
    timeout: float = 0              # default seconds for this engine (0 = DEFAULT_TIMEOUT)
    notes: str = ""
    compiled: list[tuple[re.Pattern, str, int]] = field(default_factory=list, repr=False)

    def __post_init__(self) -> None:
        flags = re.MULTILINE | re.IGNORECASE
        for m in self.markers:
            pattern, label = m[0], m[1]
            weight = m[2] if len(m) > 2 else 1
            self.compiled.append((re.compile(pattern, flags), label, weight))
        if any("{tools}" in v for v in self.env.values()):
            self.needs_luau = True


ENGINES: dict[str, Engine] = {}

HARD = 3   # weight of a signature that only this obfuscator produces


def _add(e: Engine) -> None:
    if e.key in ENGINES:
        raise ValueError(f"duplicate engine key: {e.key}")
    ENGINES[e.key] = e


_add(Engine(
    key="prometheus",
    name="Prometheus Deobfuscator",
    target="Prometheus",
    kind="node",
    root="Prometheus-Deobfuscator-main/Prometheus-Deobfuscator-main",
    entry="bin/pdeobf.js",
    args=["{in}", "-o", "{out}"],
    # pdeobf only accepts byte-exact Prometheus printer output; forks that add a
    # comment banner or newlines (25ms) are refused, so retry without the check.
    # A forced run is reported as partial.
    fallback_args=["{in}", "-o", "{out}", "--force"],
    markers=[
        (r"prometheus", "prometheus name", 2),
        (r"discord\.gg/25ms", "25ms (Prometheus fork) banner", HARD),
        (r"25ms was here", "25ms anti-tamper tag", HARD),
        (r"--\s*Obfuscated (?:by|with) Prometheus", "prometheus banner", HARD),
        # every Prometheus preset opens with a string table of decimal escapes
        (r"\Areturn\s*\(\s*function\s*\(\.\.\.\)\s*local\s+\w+\s*=\s*\{\s*\"(?:\\\d{2,3}){4,}\"",
         "prometheus string-table prologue", HARD),
        (r"\bgoto\b|::\w+::", "lua goto flattening (prometheus trait)"),
    ],
))

_add(Engine(
    key="hercules",
    name="Hercules Deobfuscator",
    target="Hercules 1.6.x - 2.0.1",
    kind="py",
    root="hercules-deobfuscator-main/hercules-deobfuscator-main/hercules/deobfhercules_fixed",
    entry="deobfhercules.py",
    args=["{in}", "{out}"],
    markers=[
        (r"hercules", "hercules name", HARD),
        (r"Hercules\s+Obfuscator", "hercules banner", HARD),
    ],
))

_add(Engine(
    key="ironveil",
    name="Ironveil V1 Deobfuscator",
    target="Ironveil v1",
    kind="node",
    root="Ironveil-Deobfuscator-V1-main/Ironveil-Deobfuscator-V1-main/deobfuscator",
    entry="index.js",
    args=["{in}", "{out}"],
    markers=[
        (r"ironveil", "ironveil name", HARD),
    ],
))

_add(Engine(
    key="luaobfuscator",
    name="LuaObfuscator Deobfuscator",
    target="LuaObfuscator Chaotic Good / Chaotic Evil",
    kind="node",
    root="LuaObfuscator-Deobfuscator-main/LuaObfuscator-Deobfuscator-main",
    entry="index.js",
    args=["{in}", "--out", "{out}"],
    markers=[
        (r"chaotic\s*good|chaotic\s*evil", "luaobfuscator tier marker", 2),
        (r"luaobfuscator", "luaobfuscator name"),
        # Chaotic presets decode strings through a v-numbered xor helper first
        (r"local function v\d+\(v\d+,v\d+\) local v\d+=\{\};for v\d+=1, ?#v\d+ do",
         "chaotic xor string bootstrap", HARD),
        (r"^local v0=(?:string\.char|tonumber);local v1=", "luaobfuscator v-local prologue"),
    ],
))

_add(Engine(
    key="luraph15",
    name="Luraph v15 Deobfuscator (Node + Python devirt)",
    target="Luraph v15.x",
    kind="node",
    root="LuraphV15_1_Deobfuscator_Newest-main/LuraphV15_1_Deobfuscator_Newest-main",
    entry="deob.js",
    args=["{in}", "-o", "{out}", "--strings"],
    markers=[
        (r"This file was protected using Luraph Obfuscator v15", "luraph v15 banner", HARD),
        (r"Luraph Obfuscator v15", "luraph v15 banner", HARD),
    ],
    notes="needs python on PATH for the symbolic devirt bridge",
))

_add(Engine(
    key="luraph14",
    name="Luraph v14.x Deobfuscator (Node + Python devirt)",
    target="Luraph v14.7 - v14.9",
    kind="node",
    root="Luraph_Deobfuscator_Sources/Luraph_Deobfuscator_Sources/v14.7_experimental_source",
    entry="deob.js",
    args=["{in}", "-o", "{out}", "--strings"],
    markers=[
        # also handles 14.8 / 14.9 better than luraph_py on real samples, so it ranks first
        (r"This file was protected using Luraph Obfuscator v14\.[789]", "luraph v14.7-14.9 banner", HARD),
        # the compressed loader (no banner): `LPH:` ascii85 blob + LZMA inflater
        (r"Luraph decompression error", "luraph compressed loader", HARD),
    ],
    notes="needs python on PATH for the symbolic devirt bridge",
))

_add(Engine(
    key="luraph_py",
    name="Luraph 14.7/14.8/14.9 Framework",
    target="Luraph v14.7 / v14.8 / v14.9 (+ IronBrew1 module)",
    kind="py",
    root="luraph-v15-v14.x-deobfuscator-main/luraph-v15-v14.x-deobfuscator-main/Deobfuscator/deobf",
    entry="cli.py",
    args=["{in}", "-o", "{out}", "--strings"],
    markers=[
        (r"This file was protected using Luraph Obfuscator v14\.[789]", "luraph v14 banner", HARD),
        (r"^\s*local init = \(function\(\.\.\.", "luraph v14.8 init shape", HARD),
    ],
    fallback_args=["{in}", "-o", "{out}", "--strings", "--trace-fallback"],
    notes="falls back to a behaviour trace when full devirt bails",
))

_add(Engine(
    key="ferib",
    name="Ferib / LuaObfuscator.com VM Deobfuscator",
    target="LuaObfuscator.com (Ferib) VM-protected scripts",
    kind="py",
    root="luraph-v15-v14.x-deobfuscator-main/luraph-v15-v14.x-deobfuscator-main",
    entry="deobfuscate.py",
    args=["{in}", "-o", "{out}"],
    markers=[
        (r"luaobfuscator\.com|ferib", "ferib signature"),
        (r"local v\d+=getfenv or function\(\) return _ENV;end", "luaobfuscator VM env shim", 2),
        (r"^local v0=(?:string\.char|tonumber);local v1=", "luaobfuscator v-local prologue"),
    ],
    notes="generic symbolic lifter, no banner required",
))

_add(Engine(
    key="fuscator77",
    name="77fuscator Deobfuscator",
    target="77fuscator 0.6.x",
    kind="dotnet",
    root="77fuscatorDeobfuscator-main/77fuscatorDeobfuscator-main",
    entry="deobfuscator.csproj",
    args=["{in}", "-o", "{out}", "--strings"],
    ext=".luac",
    markers=[
        (r"77FUS\|", "77fuscator blob header", HARD),
        (r"77fuscator", "77fuscator name", HARD),
    ],
))

_add(Engine(
    key="moonsec",
    name="Moonsec Deobfuscator",
    target="Moonsec v3",
    kind="dotnet",
    root="MoonsecDeobfuscator-master/MoonsecDeobfuscator-master",
    entry="MoonsecDeobfuscator.csproj",
    args=["-dev", "-i", "{in}", "-o", "{out}"],
    markers=[
        (r"moonsec", "moonsec name", HARD),
        (r"MoonSec\s*V\d", "moonsec banner", HARD),
    ],
))

_add(Engine(
    key="ironbrew2",
    name="IronBrew2 Devirtualizer",
    target="IronBrew 2 (incl. super-opcodes / max-cflow test flips)",
    kind="dotnet",
    root="IronbrewDeobfuscator/src",
    entry="IronbrewDeobfuscator.csproj",
    args=["{in}", "-o", "{out}"],
    ext=".luac",
    markers=[
        # IB2 ships no banner: the loader prologue and the deserializer opener are
        # its tell (6/6 IronBrew2 samples, 0 hits on 140 files of other families)
        (r"local \w+=string\.byte;local \w+=string\.char;local \w+=string\.sub;local \w+=table\.concat;"
         r"local \w+=table\.insert;local \w+=math\.ldexp;local \w+=getfenv or function\(\)return _ENV end;",
         "ironbrew2 loader prologue", HARD),
        (r"local function \w+\(\w+\)local \w+,\w+,\w+=\"\",\"\",\{\}local \w+=256;",
         "ironbrew2 deserializer", HARD),
        # the forks (25ms "ib2 fork", AztupBrew): helpers off `table, string, bit`
        # aliases and a base-36 LZW deserializer
        (r"local \w+,\w+,\w+=table,string,bit local [\w,]+=\w+\.byte,\w+\.char,\w+\.sub,"
         r"\w+\.concat,\w+\.insert,math\.ldexp,getfenv and getfenv\(\)or _ENV", "ironbrew2 fork prologue", HARD),
        (r"AztupBrew", "AztupBrew (IronBrew2 fork) banner", HARD),
    ],
    notes="writes Lua 5.1 bytecode; decompile with unluac 1.3+ (patches/ironbrew2.patch is required)",
))

_add(Engine(
    key="moonveil",
    name="MoonVeil Deobfuscator (axom)",
    target="MoonVeil v1.0 - v2.0.26",
    kind="py",
    root="moonveil-deobfuscator",
    entry="run_moonveil.py",
    args=["{in}", "-o", "{out}", "--timeout", "240"],
    timeout=300,
    markers=[
        (r"MoonVeil Obfuscator|generated using MoonVeil|protected using the MoonVeil", "moonveil banner", HARD),
        (r"moonveil\.cc", "moonveil site", 2),
    ],
    notes="static; recovers small/medium payloads fully, refuses (no output) when it cannot",
))

_add(Engine(
    key="centurion",
    name="Centurion Polymorphic Deobfuscator",
    target="Centurion v6 / v6.1",
    kind="py",
    root="centurion-deobfuscator/centurion-deobfuscator",
    entry="centurion.py",
    args=["deobfuscate", "{in}", "--out-dir", "{outdir}"],
    markers=[
        (r"centurion", "centurion name"),
    ],
    env={
        "CENT_LUAU_LUAU": "{tools}/luau{exe}",
        "CENT_LUAU_LUAU_COMPILE": "{tools}/luau-compile{exe}",
        "CENT_LUAU_LUAU_AST": "{tools}/luau-ast{exe}",
        "CENT_SANDBOX": "{vendor}/luraph-v15-v14.x-deobfuscator-main/luraph-v15-v14.x-deobfuscator-main/Deobfuscator/deobf",
        "CENT_SAMPLES": "{vendor}/centurion-deobfuscator/centurion-deobfuscator/samples",
    },
    notes="wants luau binaries (auto-provisioned into _tools/luau)",
))

_add(Engine(
    key="clyde",
    name="Clyde Deobfuscator",
    target="Clyde V2 - V6 (stack / register VM)",
    kind="node",
    root="clyde",
    entry="cli.js",
    args=["{in}", "-o", "{out}"],
    markers=[
        (r"clydeprotectionde\.cloud", "clyde protection domain", HARD),
        (r"clydeprotection", "clyde protection marker", 2),
        (r"ClydeProtection Just like VMProtect", "clyde banner", HARD),
        (r"local _dK=\{", "clyde register VM shape"),
    ],
    notes="static, handles debug/normal/max and both VM families",
))

_add(Engine(
    key="layered",
    name="Layered LuaU VM (live constant recovery)",
    target="multi-layer LuaU VM protectors (alias header + base-N pools)",
    kind="py",
    root="",
    entry="deob_live.py",
    args=["{in}", "--out", "{outdir}", "--flat", "--stubs"],
    needs_luau=True,
    markers=[
        (r"local \w+=rawset local \w+=game", "multi-layer alias header", 2),
        (r"\[\d{6,8}\]\[\d{6,8}\]", "two-level constant pool"),
    ],
    notes="runs the loader in luau and records every decrypted constant",
))

_add(Engine(
    key="luraph_rs",
    name="Luraph v14/v15 devirtualizer (Rust)",
    target="Luraph v14.x / v15.0 - v15.2",
    kind="native",
    root="luraph-rs",
    entry="src/native/target/release/luraph-deob{exe}",
    build_dir="src/native",
    args=["{in}", "-o", "{out}"],
    env={"DEOB_ROOT": "{root}"},
    timeout=600,                    # big v15.2 scripts measured at ~5 min
    markers=[
        # measured on the sample set: beats luraph15 on every v15.x (v15.0 / v15.1 clean,
        # v15.2 past the anti-tamper loop), so it outranks it by one point...
        (r"This file was protected using Luraph Obfuscator v15", "luraph v15 banner", HARD),
        (r"Luraph Obfuscator v15", "luraph v15 banner", HARD),
        (r"Luraph Obfuscator v15\.\d", "v15.x devirt preferred", 1),
        # ...but on v14 it lifts the VM loader, not the payload: after luraph14 / luraph_py
        (r"This file was protected using Luraph Obfuscator v14\.", "luraph v14 banner (fallback)", 1),
    ],
    notes="ships its own patched luau in src/bin; cargo only needed to rebuild",
))

AUTO_ORDER = [
    "luraph_rs", "luraph15", "luraph14", "luraph_py", "ferib",
    "prometheus", "clyde", "hercules", "ironveil", "luaobfuscator",
    "fuscator77", "moonsec", "ironbrew2", "moonveil", "centurion", "layered",
]
# engines registered without a slot above still take part, after the known ones
AUTO_ORDER += [k for k in ENGINES if k not in AUTO_ORDER]


def prior(key: str) -> int:
    return AUTO_ORDER.index(key) if key in AUTO_ORDER else len(AUTO_ORDER)


def engine_root(e: Engine) -> Path:
    return HOME if not e.root else VENDOR / e.root


def tool_version(cmd: str) -> str | None:
    if shutil.which(cmd) is None:
        return None
    for flag in ("--version", "-v"):
        try:
            r = subprocess.run([cmd, flag], capture_output=True, text=True, timeout=20)
        except (OSError, subprocess.SubprocessError):
            continue
        line = (r.stdout or r.stderr).strip().splitlines()
        if r.returncode == 0 and line:
            return line[0].strip()
    return "present"


def dotnet_exe(e: Engine) -> Path | None:
    """The built engine: prefer the assembly named after the project."""
    target = BUILD / e.key
    if not target.is_dir():
        return None
    stem = Path(e.entry).stem
    # a self-contained publish on Linux / macOS is a bare executable named after the project
    names = (f"{stem}.exe", f"{stem}.dll") if os.name == "nt" else (stem, f"{stem}.dll")
    for name in names:
        if (target / name).is_file():
            return target / name
    for pat in ("*.exe", "*.dll"):
        hits = sorted(target.glob(pat))
        if hits:
            return hits[0]
    return None


EXE = ".exe" if os.name == "nt" else ""
LUAU_DIR = HOME / "_tools" / "luau"
LUAU_TAG = os.environ.get("DEOB_LUAU_TAG", "0.747")


def luau_asset() -> str | None:
    """Release asset name for this platform, or None if Luau ships no binary for it."""
    if sys.platform.startswith("win"):
        return "luau-windows.zip"
    if sys.platform == "darwin":
        return "luau-macos.zip"
    if sys.platform.startswith("linux"):
        return "luau-ubuntu.zip"
    return None


def luau_ready() -> bool:
    return (LUAU_DIR / f"luau{EXE}").is_file()


def ensure_luau() -> tuple[bool, str]:
    exe = LUAU_DIR / f"luau{EXE}"
    if exe.is_file():
        return True, f"{exe} (already present)"
    asset = luau_asset()
    if asset is None:
        return False, f"no prebuilt luau for {sys.platform}; build it and copy into {LUAU_DIR}"
    import io
    import urllib.request
    import zipfile

    LUAU_DIR.mkdir(parents=True, exist_ok=True)
    url = f"https://github.com/luau-lang/luau/releases/download/{LUAU_TAG}/{asset}"
    try:
        with urllib.request.urlopen(url, timeout=120) as resp:
            blob = resp.read()
        with zipfile.ZipFile(io.BytesIO(blob)) as zf:
            for member in zf.namelist():
                dest = (LUAU_DIR / member).resolve()
                if LUAU_DIR.resolve() not in dest.parents and dest != LUAU_DIR.resolve():
                    return False, f"refusing to extract outside {LUAU_DIR}: {member}"
            zf.extractall(LUAU_DIR)
    except Exception as exc:
        return False, f"download failed ({url}): {exc}"
    if os.name != "nt":
        for p in LUAU_DIR.iterdir():
            if p.is_file() and p.name.startswith("luau"):
                p.chmod(p.stat().st_mode | 0o111)
    return exe.is_file(), str(exe)


RUNTIME = {"node": "node", "dotnet": "dotnet"}


def native_exe(e: Engine) -> Path:
    return engine_root(e) / e.entry.replace("{exe}", EXE)


def engine_ready(e: Engine) -> tuple[bool, str]:
    root = engine_root(e)
    if not root.is_dir():
        return False, "source missing"
    runtime = RUNTIME.get(e.kind, "")
    if e.kind == "dotnet":
        built = dotnet_exe(e)
        if built is not None and built.suffix.lower() != ".dll":
            runtime = ""        # apphost / self-contained publish: no `dotnet` needed
    for tool in (*e.requires, runtime):
        if tool and shutil.which(tool) is None:
            return False, f"{tool} not on PATH"
    if e.needs_luau and not luau_ready():
        return False, "luau missing (run: python deob.py setup)"
    if e.kind == "dotnet":
        if dotnet_exe(e) is None:
            return False, "not built (run: python deob.py build)"
        return True, "built"
    if e.kind == "native":
        if not native_exe(e).is_file():
            return False, "not built (needs cargo: python deob.py build)"
        return True, "built"
    if not (root / e.entry).is_file():
        return False, f"entry missing: {e.entry}"
    return True, "ready"


BUILD_TIMEOUT = 900


def _build(cmd: list[str], cwd: Path) -> subprocess.CompletedProcess:
    try:
        return subprocess.run(cmd, cwd=str(cwd), capture_output=True, text=True,
                              errors="replace", timeout=BUILD_TIMEOUT)
    except subprocess.TimeoutExpired:
        return subprocess.CompletedProcess(cmd, -9, "", f"build timed out after {BUILD_TIMEOUT}s")


def build_engine(e: Engine, verbose: bool = False) -> tuple[bool, str]:
    if e.kind == "native":
        proj = engine_root(e) / e.build_dir
        if not (proj / "Cargo.toml").is_file():
            return False, f"Cargo.toml missing in {proj}"
        if shutil.which("cargo") is None:
            if native_exe(e).is_file():
                return True, f"{native_exe(e)} (prebuilt; install Rust to rebuild)"
            return False, "cargo not on PATH (install Rust from https://rustup.rs)"
        r = _build(["cargo", "build", "--release"], proj)
        if r.returncode != 0 or not native_exe(e).is_file():
            tail = "\n".join((r.stdout + r.stderr).strip().splitlines()[-12:])
            return False, tail or "cargo build failed"
        return True, str(native_exe(e))
    if e.kind != "dotnet":
        return True, "nothing to build"
    root = engine_root(e)
    proj = root / e.entry
    if not proj.is_file():
        return False, f"project missing: {proj}"
    if shutil.which("dotnet") is None:
        return False, "dotnet not on PATH"

    outdir = BUILD / e.key
    cmd = ["dotnet", "build", str(proj), "-c", "Release", "-o", str(outdir), "-nologo", "-v", "q"]
    r = _build(cmd, root)
    if r.returncode != 0 and "NETSDK1045" in (r.stdout + r.stderr):
        work = BUILD / f"{e.key}_src"
        if work.exists():
            shutil.rmtree(work)
        shutil.copytree(root, work, ignore=shutil.ignore_patterns("bin", "obj"))
        proj2 = work / e.entry
        text = proj2.read_text(encoding="utf-8")
        text = re.sub(r"<TargetFramework>net\d+\.\d+</TargetFramework>",
                      "<TargetFramework>net8.0</TargetFramework>", text)
        proj2.write_text(text, encoding="utf-8")
        cmd = ["dotnet", "build", str(proj2), "-c", "Release", "-o", str(outdir), "-nologo", "-v", "q"]
        r = _build(cmd, work)
    if r.returncode != 0 or dotnet_exe(e) is None:
        tail = "\n".join((r.stdout + r.stderr).strip().splitlines()[-12:])
        return False, tail or "build failed"
    return True, str(dotnet_exe(e))


def build_command(e: Engine, src: Path, out: Path, outdir: Path) -> list[str]:
    if e.kind == "dotnet":
        exe = dotnet_exe(e)
        if exe is None:
            raise RuntimeError(f"{e.key}: not built")
        # a framework-dependent build is a .dll run by `dotnet`; an apphost / a
        # self-contained publish (.exe, or a bare file on Linux) runs on its own
        base = ["dotnet", str(exe)] if exe.suffix.lower() == ".dll" else [str(exe)]
    elif e.kind == "native":
        base = [str(native_exe(e))]
    elif e.kind == "node":
        base = ["node", str(engine_root(e) / e.entry)]
    else:
        base = [PY, str(engine_root(e) / e.entry)]

    subs = {"{in}": str(src), "{out}": str(out), "{outdir}": str(outdir)}
    for a in e.args:
        base.append(subs.get(a, a))
    return base


def engine_env(e: Engine) -> dict[str, str]:
    env = os.environ.copy()
    env.setdefault("PYTHONIOENCODING", "utf-8")
    env.setdefault("PYTHONUTF8", "1")
    subs = {
        "{tools}": str(LUAU_DIR),
        "{root}": str(engine_root(e)),
        "{exe}": EXE,
        "{vendor}": str(VENDOR),
        "{home}": str(HOME),
    }
    for k, v in e.env.items():
        for pat, rep in subs.items():
            v = v.replace(pat, rep)
        env[k] = v
    return env


def render_args(e: Engine, args: list[str], src: Path, out: Path, outdir: Path) -> list[str]:
    full = build_command(e, src, out, outdir)
    head = len(full) - len(e.args)
    subs = {"{in}": str(src), "{out}": str(out), "{outdir}": str(outdir)}
    return full[:head] + [subs.get(a, a) for a in args]


def snapshot(d: Path) -> dict[Path, float]:
    if not d.is_dir():
        return {}
    return {p: p.stat().st_mtime for p in d.rglob("*") if p.is_file()}


JUNK_TOKENS = ("harness", ".trace.", ".raw.", "_index", "probe", "_log")
GOOD_TOKENS = ("recovered", "reconstructed", "clean", "beautified", "maximal", "deobf", "output", "final")


def rank_output(path: Path) -> tuple[int, int]:
    name = path.name.lower()
    score = 0
    if path.suffix.lower() in (".lua", ".luac", ".luau"):
        score += 10
    elif path.suffix.lower() in TEXT_EXT:
        score += 2
    if path.suffix.lower() == ".luac":
        score += 4
    if any(t in name for t in JUNK_TOKENS):
        score -= 60
    if any(t in name for t in GOOD_TOKENS):
        score += 20
    return score, path.stat().st_size


def pick_primary(before: dict[Path, float], outdir: Path, wanted: Path) -> Path | None:
    after = snapshot(outdir)
    new = [p for p in after if p not in before or after[p] > before.get(p, 0)]
    if not new:
        new = list(after)
    new = [p for p in new if p.name != "_log.txt" and p.stat().st_size > 0]
    if not new:
        return None
    if wanted.is_file() and wanted.stat().st_size > 0 and wanted in new:
        return wanted
    return max(new, key=rank_output)



SCAN_LIMIT = 400_000   # chars of input that detection looks at


def fingerprint(text: str) -> list[tuple[str, int, str]]:
    """[(engine key, score, reasons)] ordered best first."""
    head = text[:SCAN_LIMIT]
    scored: dict[str, tuple[int, list[str]]] = {}

    for e in ENGINES.values():
        score, why = 0, []
        for rx, label, weight in e.compiled:
            n = sum(1 for _ in rx.finditer(head))
            if n:
                # repeats add a little, capped, so a huge file cannot win on volume
                score += weight + min(n - 1, 4)
                why.append(f"{label} x{n}" if n > 1 else label)
        if score:
            scored[e.key] = (score, why)

    def bump(key: str, floor: int, reason: str) -> None:
        if key not in ENGINES:
            return
        s, why = scored.get(key, (0, []))
        scored[key] = (max(s, floor), why + [reason])

    any_luraph = any(k.startswith("luraph") for k in scored)
    if not any_luraph and re.search(r"\[\d+\]\s*=\s*(?:bit32|buffer)\.\w+", head):
        bump("ferib", 1, "VM shape: opcode table over bit32/buffer")
    if re.search(r"return\s+setmetatable\s*\(\s*\{", head) and re.search(r"\bLPH", head):
        bump("luraph15", 2, "LPH marker")
    if len(head) > 20000 and re.search(r"\[\d{2,3}\]\s*=\s*function\s*\(\s*\w+\s*,\s*\w+\s*\)", head):
        for k in ("prometheus", "hercules", "ironveil"):
            if k not in scored:
                bump(k, 1, "generic VM: opcode dispatch table")

    out = [(k, v[0], ", ".join(dict.fromkeys(v[1]))) for k, v in scored.items()]
    out.sort(key=lambda t: (-t[1], prior(t[0])))
    return out


def read_source(path: Path) -> str:
    # latin-1 maps every byte, so signatures over binary noise still line up
    return path.read_bytes().decode("latin-1")



def _color_on() -> bool:
    return sys.stdout.isatty() and not os.environ.get("NO_COLOR")


def _paint(text: str, code: str) -> str:
    return f"\x1b[{code}m{text}\x1b[0m" if _color_on() else text


def _box_row(cells: list[str], widths: list[int], paint: dict[int, str] | None = None) -> str:
    parts = []
    for i, (c, w) in enumerate(zip(cells, widths)):
        cell = c.ljust(w)
        if paint and i in paint:
            cell = _paint(c, paint[i]) + " " * (w - len(c))
        parts.append(f" {cell} ")
    return "│" + "│".join(parts) + "│"


def _box_rule(widths: list[int], left: str, mid: str, right: str) -> str:
    return left + mid.join("─" * (w + 2) for w in widths) + right


def render_engines() -> list[str]:
    header = ["KEY", "TARGET", "STACK", "STATUS"]
    rows, oks = [], []
    for key in sorted(ENGINES, key=prior):
        e = ENGINES[key]
        ok, why = engine_ready(e)
        rows.append([e.key, e.target, e.kind, "ready" if ok else why])
        oks.append(ok)
    widths = [max(len(r[i]) for r in rows + [header]) for i in range(len(header))]
    ready, total = sum(oks), len(rows)

    title = f"MULTI-DEOBFUSCATOR   {total} engines   {ready} ready   {total - ready} not ready"
    inner = sum(w + 2 for w in widths) + len(widths) - 1
    lines = [
        "┌" + "─" * inner + "┐",
        "│" + (" " + title).ljust(inner) + "│",
        _box_rule(widths, "├", "┬", "┤"),
        _box_row(header, widths),
        _box_rule(widths, "├", "┼", "┤"),
    ]
    for row, ok in zip(rows, oks):
        lines.append(_box_row(row, widths, {3: "32" if ok else "33"}))
    lines.append(_box_rule(widths, "└", "┴", "┘"))
    lines.append("")
    lines.append(f"  engines : {VENDOR}")
    lines.append(f"  results : {OUTDIR}")
    if ready < total:
        lines.append("  missing sources go in _engines/<key>/ (docs/ENGINES.md), then: python deob.py setup")
    return lines


def cmd_list(args) -> int:
    if getattr(args, "json", False):
        data = []
        for key in sorted(ENGINES, key=prior):
            e = ENGINES[key]
            ok, why = engine_ready(e)
            data.append({"key": e.key, "name": e.name, "target": e.target, "kind": e.kind,
                         "ready": ok, "status": why, "notes": e.notes,
                         "root": str(engine_root(e))})
        print(json.dumps(data, indent=2))
        return 0
    for line in render_engines():
        print(line)
    return 0


def cmd_doctor(args) -> int:
    """Toolchain report: what is on PATH, what setup fetched, what each engine lacks."""
    print(f"python   : {sys.version.split()[0]}  ({PY})")
    for tool in ("node", "dotnet"):
        v = tool_version(tool)
        print(f"{tool:<9}: {v or 'not on PATH'}")
    exe = LUAU_DIR / f"luau{EXE}"
    print(f"luau     : {exe if exe.is_file() else 'missing (python deob.py setup)'}")
    print(f"engines  : {VENDOR} ({'present' if VENDOR.is_dir() else 'missing'})")
    print()
    bad = 0
    for key in sorted(ENGINES, key=prior):
        ok, why = engine_ready(ENGINES[key])
        bad += not ok
        print(f"  {_paint('ok  ', '32') if ok else _paint('miss', '33')}  {key:<14} {why}")
    return 0 if bad == 0 else 1


def cmd_detect(args) -> int:
    src = Path(args.file)
    if not src.is_file():
        print(f"no such file: {src}", file=sys.stderr)
        return 2
    text = read_source(src)
    hits = fingerprint(text)
    if getattr(args, "json", False):
        print(json.dumps([{"engine": k, "score": s, "why": w} for k, s, w in hits], indent=2))
        return 0 if hits else 1
    print(f"{src.name}  ({len(text)} bytes, {text.count(chr(10)) + 1} lines)")
    if not hits:
        print("no signature matched - run with --all to brute force")
        return 1
    for key, score, why in hits:
        e = ENGINES[key]
        ok, _ = engine_ready(e)
        print(f"  {score:>3}  {key:<14} {e.target:<40} {'ready' if ok else 'not ready'}  [{why}]")
    return 0


def _as_text(data) -> str:
    if not data:
        return ""
    return data if isinstance(data, str) else data.decode("utf-8", "replace")


DEFAULT_TIMEOUT = 300.0


def engine_timeout(e: Engine, requested: float | None) -> float:
    """An explicit --timeout wins; otherwise the engine's own default."""
    return requested if requested is not None else (e.timeout or DEFAULT_TIMEOUT)


# Output header. Engines that stamp their author's own line on the first line of
# the result (a prebuilt binary cannot be patched like the script engines in
# patches/) get it swapped for this one.
WATERMARK = "-- Deobfuscated by broskie_king | discord.gg/UgJVasDnWE"
FOREIGN_MARKS = [
    re.compile(r"^-- Deobfuscated by 2zvh \| discord\.gg/syncrypt(?=[ \t]*\r?$)", re.M),
    # the old in-house header (before the broskie_king rename)
    re.compile(r"^-- Deobfuscated by VantaTools \| discord\.gg/UgJVasDnWE(?=[ \t]*\r?$)", re.M),
    # moonveil (axom): a block comment with the author's channel + invite
    re.compile(r"\A--\[\[\s*deobfuscated by Axomic moonveil deobfuscator.*?\]\]", re.S | re.I),
]


def rebrand(path: Path) -> bool:
    """Replace a foreign watermark line in the first 1 KB of a text result."""
    try:
        data = path.read_bytes()
    except OSError:
        return False
    head = data[:1024].decode("latin-1")
    for rx in FOREIGN_MARKS:
        new, n = rx.subn(WATERMARK, head, count=1)
        if n:
            path.write_bytes(new.encode("latin-1") + data[1024:])
            return True
    return False


def kill_tree(proc: subprocess.Popen) -> None:
    """Kill an engine and everything it started (luau, node, dotnet helpers)."""
    try:
        if os.name == "nt":
            subprocess.run(["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                           capture_output=True, timeout=30)
        else:
            import signal  # noqa: PLC0415
            os.killpg(proc.pid, signal.SIGKILL)
    except (OSError, subprocess.SubprocessError):
        pass
    try:
        proc.kill()
    except OSError:
        pass


def run_tree(cmd: list[str], cwd: Path, timeout: float, env: dict) -> subprocess.CompletedProcess:
    """subprocess.run with a timeout that also stops the engine's children.

    `subprocess.run(timeout=...)` kills only the direct child. An engine that
    spawned luau / node leaves it running with our stdout pipe still open, and
    the wait for that pipe then never ends: the job hangs until the bot's own
    timeout. The engine runs in its own process group so the whole tree goes.
    """
    kw: dict = {}
    if os.name == "nt":
        kw["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP
    else:
        kw["start_new_session"] = True
    proc = subprocess.Popen(cmd, cwd=str(cwd), stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            stdin=subprocess.DEVNULL, env=env, **kw)
    try:
        out, err = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        kill_tree(proc)
        try:
            out, err = proc.communicate(timeout=15)
        except subprocess.TimeoutExpired:
            # something outside the group still holds the pipes: stop waiting
            for pipe in (proc.stdout, proc.stderr):
                try:
                    pipe.close()
                except OSError:
                    pass
            out, err = b"", b""
        raise subprocess.TimeoutExpired(cmd, timeout, output=out, stderr=err) from None
    return subprocess.CompletedProcess(cmd, proc.returncode, out, err)


def run_engine(e: Engine, src: Path, workdir: Path, timeout: float, verbose: bool) -> dict:
    outdir = workdir / e.key
    if outdir.exists():
        shutil.rmtree(outdir)
    outdir.mkdir(parents=True)
    if src.suffix.lower() not in (".lua", ".luau"):
        # luraph_rs (and other engines) refuse a script saved as .txt
        # (outside outdir: everything in there is taken for engine output)
        copy = workdir / f"_input_{e.key}" / (src.stem + ".lua")
        copy.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(src, copy)
        src = copy
    wanted = outdir / (src.stem + "_deobf" + e.ext)
    before = snapshot(outdir)
    env = engine_env(e)

    attempts = [("primary", e.args)]
    if e.fallback_args:
        attempts.append(("fallback", e.fallback_args))

    log_parts: list[str] = []
    t0 = time.time()
    code, out, err = 0, "", ""
    mode_used = "primary"

    for mode, argset in attempts:
        cmd = render_args(e, argset, src.resolve(), wanted, outdir)
        log_parts.append(f"$ {subprocess.list2cmdline(cmd)}")
        try:
            proc = run_tree(cmd, engine_root(e), timeout, env)
            code, out, err = proc.returncode, _as_text(proc.stdout), _as_text(proc.stderr)
        except subprocess.TimeoutExpired as exc:
            code = -9
            out = _as_text(exc.stdout)
            err = _as_text(exc.stderr) + f"\ntimeout after {timeout}s"
        except OSError as exc:
            code, out, err = -1, "", f"{type(exc).__name__}: {exc}"
        log_parts.append(f"--- {mode} exit {code} ---\n--- stdout ---\n{out}\n--- stderr ---\n{err}")
        mode_used = mode
        if code == 0 and pick_primary(before, outdir, wanted) is not None:
            break
    dt = time.time() - t0

    (outdir / "_log.txt").write_text(
        f"engine: {e.key}\nexit  : {code}\nmode  : {mode_used}\n\n" + "\n\n".join(log_parts),
        encoding="utf-8")

    primary = pick_primary(before, outdir, wanted)
    if primary is not None:
        rebrand(primary)
        if e.key.startswith("luraph"):
            # markers behind Luraph's tamper trap sit in code that never runs
            deadcode.prune_file(primary)
    files = sorted(p for p in outdir.rglob("*") if p.is_file() and p.name != "_log.txt")
    size = primary.stat().st_size if primary else 0
    produced = size > 0
    # several engines exit 0 with a 15-byte stub on a 200 KB input: that is not a success
    tiny = produced and size < 64 and src.stat().st_size > 2048
    degraded = degradation(out + "\n" + err, primary) if produced else []
    if tiny:
        degraded.insert(0, f"{size}-byte stub for a {src.stat().st_size}-byte input")
    # a trace that recorded nothing is no result at all: let the next engine run
    if EMPTY_TRACE in degraded or TAMPER_LOOP in degraded or LOADER_STUB in degraded \
            or DEVIRT_ONLY in degraded:
        produced = False
    ok = produced and code == 0 and mode_used == "primary" and not degraded
    status = "ok" if ok else ("partial" if produced else "fail")
    if verbose:
        for line in (out + err).strip().splitlines()[-6:]:
            print(f"    | {line}")
    return {
        "engine": e.key,
        "ok": ok,
        "status": status,
        "exit": code,
        "mode": mode_used,
        "seconds": round(dt, 2),
        "primary": str(primary) if primary else None,
        "size": size,
        "files": [str(p) for p in files],
        "degraded": degraded,
        "stderr_tail": "\n".join(err.strip().splitlines()[-4:]),
    }


# Engines that exit 0 often still say, in their own words, that the result is
# incomplete. Any of these turns an `ok` into `partial`.
DEGRADED_LOG = [
    (r"run status:\s*script error", "replay hit a script error"),
    (r"run status:\s*aborted", "replay aborted (endless loop / budget)"),
    (r"trace-assisted|trace-only|--trace-fallback|writing behaviou?r trace|wrote a behaviou?r trace",
     "trace fallback, not a full lift"),
    (r"resolved to bootstrap|runtime scaffolding|\d+ Luraph runtime stub", "lifted the loader, not the payload"),
    (r"unresolved VM state", "unresolved VM states"),
    (r"\b(\d+) unlifted blocks", "unlifted blocks"),
]
DEGRADED_OUT = [
    (r"not devirtualized", "functions left virtualized"),
    (r"devirt: unstructured jump", "unstructured jumps in output"),
    (r"error\(\"devirt:(?! unstructured jump)", "unrecovered blocks (error(\"devirt:...\"))"),
]
OUT_SCAN = 4_000_000   # bytes of the primary output scanned for degradation markers
# The sandbox tracers write a `-- run status: ...` / `-- N statements recorded`
# header into the result itself, and some (luraph_rs without --verbose) print
# neither to the console, so the header is the only place that says "trace".
TRACE_HEAD = 4096
TRACE_MARKS = [
    (r"^--\s*run status:", "behaviour trace, not a lift"),
    (r"^--\s*run status:\s*script error", "replay hit a script error"),
    (r"^--\s*run status:\s*(?:aborted|stopped)", "replay aborted (endless loop / budget)"),
]
EMPTY_TRACE = "empty trace (the script recorded nothing)"
# Luraph's loader installs these before the payload runs (`_bsdata0` handoff,
# request / syn / table.concat hooks in getgenv, _G and shared). A trace that
# holds nothing else never reached the script, whatever the engine claims.
LURAPH_PREAMBLE = re.compile(
    r"(?:getgenv\(\)|_G|shared)\.(?:request|http_request|httpRequest|httprequest|http|syn|table|_bsdata0)\s*=")


def preamble_only(body: str) -> bool:
    """Every top-level statement of the result is Luraph's environment preamble."""
    tops = [ln for ln in body.splitlines()
            if ln and not ln[0].isspace() and not ln.startswith(("--", "}", "end", ")"))]
    return bool(tops) and all(LURAPH_PREAMBLE.match(ln) for ln in tops)


TAMPER_LOOP = "anti-tamper loop only (the script's integrity check caught the sandbox)"
LOADER_STUB = "lifted Luraph's loader stub, not the script"
DEVIRT_ONLY = "the lift recovered no code, only blocks it could not lift"

# a line that is only a marker of something the lift could not recover
NO_CODE_LINE = re.compile(
    r'^\s*(?:error\("(?:devirt:|Luraph runtime function)[^\n]*\)'
    r"|local function luraph_runtime\d+\(\.\.\.\)|end|return|;)\s*$")


def devirt_markers_only(body: str) -> bool:
    """Every statement of the result is an unrecoverable-block marker.

    A devirtualizer that fails on the first block still writes a file, e.g. one
    `error("devirt: symbolic next pc ...")` line: a successful exit with no code.
    """
    code = re.sub(r"--\[(=*)\[.*?\]\1\]|--[^\n]*", "", body, flags=re.S)
    lines = [ln for ln in code.splitlines() if ln.strip()]
    return bool(lines) and all(NO_CODE_LINE.match(ln) for ln in lines)


def tamper_loop_only(body: str) -> bool:
    """The result is nothing but an endless loop that calls nothing.

    Luraph answers a failed integrity check (or a failed key check) by spinning
    in `while true do ... end`. A lift taken after that point recovers exactly
    that loop: a few hundred bytes that say nothing about the script.
    """
    code = re.sub(r"--\[(=*)\[.*?\]\1\]|--[^\n]*", "", body, flags=re.S)
    code = re.sub(r"\s+", " ", code).strip()
    if not code or len(code) > 600 or not re.search(r"\b(?:while\s+true\s+do|repeat)\b", code):
        return False
    calls = re.sub(r"\bfunction\s*[\w.:]*\s*\(", "", code)
    # setmetatable(...) / return(...) wrappers around the loop are not the script
    calls = re.sub(r"\b(?:return|setmetatable|function|local|and|or|not|if|then|in)\s*\(", "", calls)
    return re.search(r"[\w\]\)]\s*\(|:\w+\s*\(", calls) is None


def degradation(log: str, primary: Path | None) -> list[str]:
    """Why a run that 'succeeded' is actually incomplete; empty when it is clean."""
    why = []
    for pattern, label in DEGRADED_LOG:
        hits = re.findall(pattern, log, re.IGNORECASE)
        if label == "unlifted blocks":
            hits = [h for h in hits if int(h) > 0]
        if hits:
            why.append(label)
    if primary is not None:
        with open(primary, "rb") as fh:
            body = fh.read(OUT_SCAN).decode("latin-1")
        for pattern, label in DEGRADED_OUT:
            n = len(re.findall(pattern, body))
            if n:
                why.append(f"{label} x{n}")
        head = body[:TRACE_HEAD]
        for pattern, label in TRACE_MARKS:
            if re.search(pattern, head, re.M | re.I) and label not in why:
                why.append(label)
        m = re.search(r"^--\s*(\d+) statements? recorded", head, re.M)
        if (m and int(m.group(1)) == 0) or (len(body) < OUT_SCAN and preamble_only(body)):
            why.insert(0, EMPTY_TRACE)
        elif len(body) < 8192 and tamper_loop_only(body):
            why.insert(0, TAMPER_LOOP)
        elif len(body) < OUT_SCAN and devirt_markers_only(body):
            why.insert(0, DEVIRT_ONLY)
        elif "Luraph runtime function, not devirtualized" in body \
                and len(re.findall(r"\(nil\)\[\d+\]\(", body)) >= 3:
            # the lift walked Luraph's own loader (calls through registers it
            # never resolved), not the script it carries
            why.insert(0, LOADER_STUB)
    return why


STATUS_TAG = {"ok": " ok ", "partial": "part", "fail": "fail"}
STATUS_COLOR = {"ok": "32", "partial": "33", "fail": "31"}


def cmd_run(args) -> int:
    src = Path(args.file)
    if not src.is_file():
        print(f"no such file: {src}", file=sys.stderr)
        return 2
    text = read_source(src)

    if args.engine:
        unknown = [k for k in args.engine if k not in ENGINES]
        if unknown:
            print(f"unknown engine: {', '.join(unknown)} (see: python deob.py list)", file=sys.stderr)
            return 2
        keys = list(dict.fromkeys(args.engine))
    elif args.all:
        keys = list(AUTO_ORDER)
    else:
        hits = fingerprint(text)
        if hits:
            print("detected: " + ", ".join(f"{k}({s})" for k, s, _ in hits))
            keys = [k for k, _s, _w in hits]
            if args.fallthrough:
                keys += [k for k in AUTO_ORDER if k not in keys]   # then the rest of the ladder
        else:
            print("detected: nothing - brute forcing")
            keys = list(AUTO_ORDER)

    digest = hashlib.sha1(str(src.resolve()).encode("utf-8")).hexdigest()[:8]
    workdir = OUTDIR / f"{src.stem}-{digest}"
    workdir.mkdir(parents=True, exist_ok=True)

    results: list[dict] = []
    skipped: list[str] = []
    keep_going = args.all or (args.engine and len(keys) > 1)
    try:
        for key in keys:
            e = ENGINES[key]
            ready, why = engine_ready(e)
            if not ready:
                skipped.append(key)
                if args.verbose or args.engine:
                    print(f"[skip] {key}: {why}")
                continue
            print(f"[run ] {key} -> {e.target}", flush=True)
            res = run_engine(e, src, workdir, engine_timeout(e, args.timeout), args.verbose)
            results.append(res)
            tag = _paint(STATUS_TAG[res["status"]], STATUS_COLOR[res["status"]])
            if res["ok"]:
                print(f"[{tag}] {key}: {res['size']} bytes in {res['seconds']}s -> {res['primary']}")
                if not keep_going:
                    break
            elif res["status"] == "partial":
                reason = "; ".join(res["degraded"]) or f"exit {res['exit']}"
                print(f"[{tag}] {key}: {res['size']} bytes, incomplete ({reason}) "
                      f"-> {res['primary']}")
            else:
                last = res["stderr_tail"].splitlines()[-1] if res["stderr_tail"] else ""
                print(f"[{tag}] {key}: exit {res['exit']} in {res['seconds']}s"
                      + (f" | {last[:160]}" if last else ""))
    except KeyboardInterrupt:
        print("\ninterrupted - writing what finished so far", file=sys.stderr)

    if skipped and not (args.verbose or args.engine):
        print(f"[skip] {len(skipped)} engine(s) not ready: {', '.join(skipped)} (python deob.py doctor)")

    (workdir / "report.json").write_text(
        json.dumps({"input": str(src), "workdir": str(workdir), "results": results,
                    "skipped": skipped}, indent=2), encoding="utf-8")

    wins = [r for r in results if r["ok"]]
    usable = wins or [r for r in results if r["status"] == "partial"]

    if len(results) > 1 and (args.all or not wins):
        print()
        for r in sorted(results, key=lambda r: (r["status"] != "ok", -r["size"], r["engine"])):
            mark = {"ok": "ok", "partial": "part", "fail": "fail"}[r["status"]]
            print(f"  {mark:<5} {r['engine']:<14} {r['size']:>9} bytes  {r['seconds']:>6}s")
        print()

    if usable:
        best = max(usable, key=lambda r: (r["ok"], r["size"]))
        if args.out:
            Path(args.out).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(best["primary"], args.out)
            print(f"wrote {args.out}  (from {best['engine']}, {best['size']} bytes"
                  f"{'' if best['ok'] else ', partial'})")
        else:
            print(f"best: {best['engine']} -> {best['primary']}")
    elif not results:
        print("no engine could run - see: python deob.py doctor", file=sys.stderr)
    print(f"report: {workdir / 'report.json'}")
    return 0 if wins else (3 if usable else 1)


def cmd_build(args) -> int:
    keys = args.engine or [k for k, e in ENGINES.items() if e.kind in ("dotnet", "native")]
    rc = 0
    for key in keys:
        e = ENGINES.get(key)
        if e is None:
            print(f"unknown engine: {key}", file=sys.stderr)
            rc = 2
            continue
        print(f"[build] {key} ...")
        ok, msg = build_engine(e, args.verbose)
        print(f"[{' ok ' if ok else 'fail'}] {key}: {msg.splitlines()[-1] if msg else ''}")
        if not ok:
            rc = 1
            if args.verbose:
                print(msg)
    return rc


PATCH_DIR = HOME / "patches"
# (engine key, patch file, leading path components to strip). Each patch fixes
# a bug found on real samples in a vendored engine; see patches/README.md.
PATCHES = [
    ("luraph15", "luraph15.patch", 2),
    ("luaobfuscator", "luaobfuscator-watermark.patch", 3),
    ("ironveil", "ironveil-watermark.patch", 3),
    ("prometheus", "prometheus-parser.patch", 2),
    ("ironbrew2", "ironbrew2.patch", 3),
    ("moonveil", "moonveil-launcher.patch", 2),
    # the Roblox sandbox the Luraph tracers share (one copy per engine)
    ("luraph_rs", "luraph-rs-sandbox.patch", 1),
    ("luraph15", "luraph15-sandbox.patch", 1),
    ("luraph14", "luraph14-sandbox.patch", 1),
    ("luraph_py", "luraph-py-sandbox.patch", 1),
]


def apply_patch(e: Engine, patch: Path, strip: int) -> tuple[str, str]:
    """('applied' | 'already' | 'skip' | 'conflict', detail). Idempotent."""
    root = engine_root(e)
    if not root.is_dir():
        return "skip", "engine sources not present"
    if shutil.which("git") is None:
        return "skip", "git not on PATH (needed for git apply)"

    def git_apply(*extra: str) -> subprocess.CompletedProcess:
        return subprocess.run(["git", "apply", f"-p{strip}", *extra, str(patch)], cwd=str(root),
                              capture_output=True, text=True, errors="replace")

    if git_apply("--reverse", "--check").returncode == 0:
        return "already", patch.name
    if git_apply("--check").returncode != 0:
        return "conflict", git_apply("--check").stderr.strip().splitlines()[0][:160]
    r = git_apply()
    return ("applied", patch.name) if r.returncode == 0 else ("conflict", r.stderr.strip()[:160])


def cmd_patch(args) -> int:
    rc = 0
    for key, name, strip in PATCHES:
        state, detail = apply_patch(ENGINES[key], PATCH_DIR / name, strip)
        tag = {"applied": " ok ", "already": " ok ", "skip": "skip", "conflict": "fail"}[state]
        print(f"[{tag}] {key}: {state} ({detail})")
        rc |= state == "conflict"
    return rc


def cmd_setup(args) -> int:
    print("[setup] luau binaries ...")
    ok, msg = ensure_luau()
    print(f"[{' ok ' if ok else 'fail'}] luau: {msg}")
    print("[setup] engine patches ...")
    cmd_patch(args)
    print("[setup] .NET / native engines ...")
    rc = 0
    for key, e in ENGINES.items():
        if e.kind not in ("dotnet", "native"):
            continue
        marker = (engine_root(e) / e.build_dir / "Cargo.toml") if e.kind == "native" else (engine_root(e) / e.entry)
        if not marker.is_file():
            print(f"[skip] {key}: engine sources not present")
            continue
        built, msg = build_engine(e)
        print(f"[{' ok ' if built else 'fail'}] {key}: {msg.splitlines()[-1] if msg else ''}")
        rc |= 0 if built else 1
    return 0 if ok and rc == 0 else 1


def cmd_selftest(args) -> int:
    cases = [
        ("hercules", "hercules-deobfuscator-main/hercules-deobfuscator-main/hercules/deobfhercules_fixed/test_samples/sample_VM.lua"),
        ("ironveil", "Ironveil-Deobfuscator-V1-main/Ironveil-Deobfuscator-V1-main/Samples/obf.lua"),
        ("fuscator77", "77fuscatorDeobfuscator-main/77fuscatorDeobfuscator-main/tests/hello-obfuscated.lua"),
        ("luraph15", "luraph-v15-v14.x-deobfuscator-main/luraph-v15-v14.x-deobfuscator-main/SON.LUA"),
        ("luraph_py", "luraph-v15-v14.x-deobfuscator-main/luraph-v15-v14.x-deobfuscator-main/Deobfuscator/deobf/.SON.luraph_v14_7_work/SON.src.lua"),
        ("luraph14", "luraph-v15-v14.x-deobfuscator-main/luraph-v15-v14.x-deobfuscator-main/Deobfuscator/deobf/.SON.luraph_v14_7_work/SON.src.lua"),
        ("centurion", "centurion-deobfuscator/centurion-deobfuscator/samples/centuration7th.lua"),
    ]
    workdir = OUTDIR / "_selftest"
    workdir.mkdir(parents=True, exist_ok=True)
    fails = 0
    for key, rel in cases:
        e = ENGINES[key]
        ok, status = engine_ready(e)
        sample = VENDOR / rel
        if not sample.is_file():
            print(f"[skip] {key}: sample not bundled ({rel})")
            continue
        if not ok:
            print(f"[skip] {key}: {status}")
            continue
        res = run_engine(e, sample, workdir, engine_timeout(e, args.timeout), args.verbose)
        tag = _paint(STATUS_TAG[res["status"]], STATUS_COLOR[res["status"]])
        print(f"[{tag}] {key} on {sample.name}: {res['size']} bytes, {res['seconds']}s"
              + (f" ({res['mode']})" if res["mode"] != "primary" else ""))
        fails += 1 if res["status"] == "fail" else 0
    return 0 if fails == 0 else 1


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")
    ap = argparse.ArgumentParser(prog="deob", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("list", help="show every engine and whether it is ready")
    p.add_argument("--json", action="store_true", help="machine-readable output")
    p.set_defaults(func=cmd_list)

    p = sub.add_parser("doctor", help="check node / dotnet / luau and say what each engine lacks")
    p.set_defaults(func=cmd_doctor)

    p = sub.add_parser("detect", help="fingerprint an obfuscated file")
    p.add_argument("file")
    p.add_argument("--json", action="store_true", help="machine-readable output")
    p.set_defaults(func=cmd_detect)

    p = sub.add_parser("run", help="deobfuscate")
    p.add_argument("file")
    p.add_argument("-e", "--engine", action="append", help="engine key(s), repeatable")
    p.add_argument("--all", action="store_true", help="run every engine, keep every dump")
    p.add_argument("-o", "--out", help="copy the best result here")
    p.add_argument("--fallthrough", action="store_true",
                   help="after the detected engines, try the rest of the ladder too")
    p.add_argument("--timeout", type=float, default=None,
                   help="seconds per engine (default 300, luraph_rs 600)")
    p.add_argument("-v", "--verbose", action="store_true")
    p.set_defaults(func=cmd_run)

    p = sub.add_parser("setup", help="fetch luau, apply engine patches, build the .NET / native engines")
    p.set_defaults(func=cmd_setup)

    p = sub.add_parser("patch", help="apply the bundled engine fixes (idempotent)")
    p.set_defaults(func=cmd_patch)

    p = sub.add_parser("build", help="build the .NET / native engines")
    p.add_argument("-e", "--engine", action="append")
    p.add_argument("-v", "--verbose", action="store_true")
    p.set_defaults(func=cmd_build)

    p = sub.add_parser("selftest", help="smoke test engines on their bundled samples")
    p.add_argument("--timeout", type=float, default=None)
    p.add_argument("-v", "--verbose", action="store_true")
    p.set_defaults(func=cmd_selftest)

    args = ap.parse_args(argv)
    OUTDIR.mkdir(parents=True, exist_ok=True)
    try:
        return args.func(args)
    except KeyboardInterrupt:
        print("\ninterrupted", file=sys.stderr)
        return 130


if __name__ == "__main__":
    sys.exit(main())
