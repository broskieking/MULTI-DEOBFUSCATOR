"""Stdlib-only tests: python -m unittest discover -s tests"""
from __future__ import annotations

import shutil
import subprocess
import sys
import tempfile
import textwrap
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import deob  # noqa: E402
import deob_live  # noqa: E402
from luatok import block_end, paren_end, tokens  # noqa: E402
from tools.extract_payload import find_call_literal, find_function  # noqa: E402


class LexerTests(unittest.TestCase):
    def test_long_comment_hides_keywords(self):
        src = "local function f() --[[ end end ]] return 1 end tail"
        self.assertEqual(src[:block_end(src, 6)], src[:src.index(" tail")])

    def test_long_string_with_level(self):
        src = 'x = [==[ a ]] "end" ]==] y'
        kinds = [(k, t) for k, t, _s, _e in tokens(src)]
        self.assertIn(("string", '[==[ a ]] "end" ]==]'), kinds)
        self.assertEqual(kinds[-1], ("word", "y"))

    def test_index_bracket_is_not_long_string(self):
        kinds = [t for _k, t, _s, _e in tokens("a[b[1]]")]
        self.assertEqual(kinds, ["a", "[", "b", "[", "1", "]", "]"])

    def test_numbers_with_exponents(self):
        nums = [t for k, t, _s, _e in tokens("1e-5 0x1p+4 0xFFe-1 .5") if k == "number"]
        self.assertEqual(nums, ["1e-5", "0x1p+4", "0xFFe", "1", ".5"])

    def test_paren_end_skips_strings(self):
        src = 'f("(", ")", g(1)) rest'
        self.assertEqual(src[:paren_end(src, 1)], 'f("(", ")", g(1))')

    def test_escaped_quote(self):
        toks = list(tokens(r'"a\"b" c'))
        self.assertEqual(toks[0][1], r'"a\"b"')


class LiveTests(unittest.TestCase):
    SRC = textwrap.dedent('''\
        local s = "dec(\\"aaaaaaaaaaaa\\")"
        --[[ dec("bbbbbbbbbbbbbbbb") ]]
        local function dec(x, k) return x end
        local o = { dec = dec }
        local a = dec("cccccccccccc", 1)
        local b = o.dec("dddddddddddd", 1)
        local c = o:dec("eeeeeeeeeeee")
        local d = dec("short", 1)
        local e = dec(dec("ffffffffffff", 1), 2)
        return a
        ''')

    def test_only_real_plain_calls_are_wrapped(self):
        out, n = deob_live.wrap_decryptor_calls(self.SRC)
        self.assertEqual(n, 2)
        self.assertIn('__rec("dec", dec("cccccccccccc", 1))', out)
        self.assertIn('o.dec("dddddddddddd", 1)', out)
        self.assertNotIn("o.__rec", out)
        self.assertIn('"dec(\\"aaaaaaaaaaaa\\")"', out)

    def test_local_functions_ignore_comments(self):
        names = [n for n, _s, _e in deob_live.find_local_functions(
            "--[[ local function fake() end ]]\nlocal function real() end")]
        self.assertEqual(names, ["real"])

    def test_lua_quote_roundtrip_is_ascii_safe(self):
        q = deob_live.lua_quote('a"b\\c\n\x00\x7f')
        self.assertEqual(q, '"a\\"b\\\\c\\n\\000\\127"')

    def test_harness_wraps_in_pcall(self):
        code, _ = deob_live.build_harness("return 1", stubs=False)
        self.assertIn("local function __replay(...)\nreturn 1\nend", code)
        self.assertIn("pcall(__replay)", code)

    def test_bytecode_sniff(self):
        self.assertTrue(deob_live.looks_bytecode(b"\x1bLuaQ\x00\x01\x04"))
        self.assertFalse(deob_live.looks_bytecode(b"hello world, plain text here"))

    def test_parse_values(self):
        values, err = deob_live.parse_values("@@V dec string 2 6869\n@@ERR boom\nnoise")
        self.assertEqual(values, [("dec", "string", b"hi")])
        self.assertEqual(err, "boom")

    @unittest.skipUnless(deob_live.luau_path().is_file(), "luau not installed")
    def test_end_to_end(self):
        src = textwrap.dedent('''\
            local function dec(s, k)
              local t = {}
              for i = 1, #s do t[i] = string.char(bit32.bxor(string.byte(s, i), k)) end
              return table.concat(t)
            end
            local x = dec("''' + "".join(f"\\{b ^ 5}" for b in b"HttpService") + '''", 5)
            return game:GetService(x)
            ''')
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "t.lua"
            p.write_text(src, encoding="latin-1")
            rc = deob_live.main([str(p), "--out", d, "--flat", "--quiet"])
            self.assertEqual(rc, 0)
            self.assertIn("HttpService", (Path(d) / "strings.txt").read_text(encoding="utf-8"))
            self.assertIn("GetService", (Path(d) / "report.json").read_text(encoding="utf-8"))


class ExtractTests(unittest.TestCase):
    def test_find_function_and_literal(self):
        src = "x() local function foo(a) if a then end end\nfoo([[long]]) foo('q')"
        start, end = find_function(src, "foo")
        self.assertTrue(src[start:end].startswith("local function foo"))
        self.assertTrue(src[start:end].endswith("end end"))
        self.assertEqual(find_call_literal(src, "foo", 0)[0], "long")
        self.assertEqual(find_call_literal(src, "foo", 1)[0], "q")


class DetectTests(unittest.TestCase):
    def test_banner_wins(self):
        hits = deob.fingerprint("-- This file was protected using Luraph Obfuscator v15.1\nreturn 1")
        self.assertEqual([k for k, _s, _w in hits][:2], ["luraph_rs", "luraph15"])

    def test_opcode_table_hint_reaches_ferib(self):
        hits = deob.fingerprint("local t = { [1] = bit32.bxor, [2] = bit32.band }")
        self.assertIn("ferib", [k for k, _s, _w in hits])

    def top(self, text):
        hits = deob.fingerprint(text)
        return hits[0][0] if hits else None

    def test_prometheus_prologue_without_banner(self):
        src = 'return(function(...)local z={"\\073\\107\\097\\113\\079\\047","\\073\\077"}'
        self.assertEqual(self.top(src), "prometheus")

    def test_luraph_14_9_prefers_luraph14(self):
        src = "-- This file was protected using Luraph Obfuscator v14.9 [https://lura.ph/]\nreturn({})"
        self.assertEqual([k for k, _s, _w in deob.fingerprint(src)][:3],
                         ["luraph14", "luraph_py", "luraph_rs"])

    def test_chaotic_bootstrap_goes_to_luaobfuscator(self):
        src = ("local v0=string.char;local v1=string.byte;local function v7(v24,v25) "
               "local v26={};for v41=1, #v24 do v6(v26,v0(v4(v1(v24),v1(v25))));end return v5(v26);end")
        self.assertEqual(self.top(src), "luaobfuscator")

    def test_luaobfuscator_vm_goes_to_ferib(self):
        src = ("local v0=tonumber;local v1=string.byte;local v9=getfenv or function() "
               "return _ENV;end ;local v10=setmetatable;")
        hits = [k for k, _s, _w in deob.fingerprint(src)]
        self.assertEqual(hits[0], "ferib")
        self.assertIn("luaobfuscator", hits)

    def test_nothing(self):
        self.assertEqual(deob.fingerprint("print('hi')"), [])

    def test_every_engine_has_a_prior(self):
        self.assertEqual(sorted(deob.AUTO_ORDER), sorted(deob.ENGINES))

    def test_marker_weights(self):
        e = deob.ENGINES["moonsec"]
        self.assertTrue(all(w == deob.HARD for _rx, _l, w in e.compiled))


class RunnerTests(unittest.TestCase):
    """Drive run_engine with throwaway python engines."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.src = self.tmp / "in.lua"
        self.src.write_text("x" * 4096, encoding="utf-8")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def engine(self, body: str, **kw) -> deob.Engine:
        script = self.tmp / "eng.py"
        script.write_text(textwrap.dedent(body), encoding="utf-8")
        return deob.Engine(key="t", name="t", target="t", kind="py", root=str(self.tmp),
                           entry="eng.py", args=["{in}", "{out}"], **kw)

    def run_it(self, e, timeout=30):
        # root is absolute, so VENDOR / root resolves to the temp dir
        return deob.run_engine(e, self.src, self.tmp / "work", timeout, False)

    def test_ok(self):
        r = self.run_it(self.engine("import sys; open(sys.argv[2], 'w').write('-- clean\\n' * 20)"))
        self.assertEqual(r["status"], "ok")

    def test_timeout_kills_the_engines_children(self):
        # the engine starts a long-lived child that inherits our stdout pipe; a
        # timeout must not wait for that child to exit on its own
        e = self.engine(
            "import subprocess, sys, time\n"
            "subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(120)'])\n"
            "time.sleep(120)\n")
        t0 = time.time()
        r = self.run_it(e, timeout=2)
        self.assertLess(time.time() - t0, 60)
        self.assertEqual(r["status"], "fail")

    def test_tiny_stub_is_partial(self):
        r = self.run_it(self.engine("import sys; open(sys.argv[2], 'w').write('x')"))
        self.assertEqual(r["status"], "partial")

    def test_nonzero_exit_is_partial(self):
        r = self.run_it(self.engine(
            "import sys; open(sys.argv[2], 'w').write('y' * 500); sys.exit(1)"))
        self.assertEqual(r["status"], "partial")

    def test_no_output_is_fail(self):
        r = self.run_it(self.engine("import sys; sys.stderr.write('nope'); sys.exit(2)"))
        self.assertEqual(r["status"], "fail")
        self.assertIn("nope", r["stderr_tail"])

    def test_trace_header_is_partial(self):
        # luraph_rs without --verbose prints only "wrote a behaviour trace"; the
        # header inside the file is what says it was a trace
        r = self.run_it(self.engine(
            "import sys\n"
            "open(sys.argv[2], 'w').write('-- run status: finished\\n-- 12 statements recorded in 0.1s\\n' + 'x=1\\n' * 40)\n"
            "print('[!] Could not devirtualize: wrote a behaviour trace instead')\n"))
        self.assertEqual(r["status"], "partial")
        self.assertIn("trace fallback, not a full lift", r["degraded"])

    def test_empty_trace_is_fail(self):
        r = self.run_it(self.engine(
            "import sys\n"
            "open(sys.argv[2], 'w').write('-- run status: script error: boom\\n-- 0 statements recorded in 0.05s\\n' + ' ' * 200)\n"))
        self.assertEqual(r["status"], "fail")
        self.assertIn(deob.EMPTY_TRACE, r["degraded"])

    def test_script_error_trace_is_flagged(self):
        r = self.run_it(self.engine(
            "import sys\n"
            "open(sys.argv[2], 'w').write('-- run status: script error: x\\n-- 40 statements recorded\\n' + 'y=2\\n' * 40)\n"))
        self.assertEqual(r["status"], "partial")
        self.assertIn("replay hit a script error", r["degraded"])

    def test_luraph_preamble_alone_is_empty(self):
        pre = ("getgenv().request = function(arg, arg2)\nend\n"
               "_G.syn = {\n\trequest = function(arg, arg2)\n\tend\n}\n"
               "shared._bsdata0 = {\n\t\"x\",\n\t1\n}\n")
        self.assertTrue(deob.preamble_only(pre))
        self.assertFalse(deob.preamble_only(pre + "local Players = game:GetService(\"Players\")\n"))
        self.assertFalse(deob.preamble_only("-- just a comment\n"))

    def test_anti_tamper_loop_alone_is_no_result(self):
        loop = ("-- Deobfuscated by x\n\nwhile true do\n\tlocal function fn(arg, key)\n"
                "\t\treturn arg[key]\n\tend\nend\n")
        self.assertTrue(deob.tamper_loop_only(loop))
        self.assertFalse(deob.tamper_loop_only("while true do\n\tprint(1)\n\ttask.wait(1)\nend\n"))
        self.assertFalse(deob.tamper_loop_only("while true do game:GetService(\"RunService\").Heartbeat:Wait() end"))
        r = self.run_it(self.engine(
            "import sys\n"
            "open(sys.argv[2], 'w').write('while true do\\n  local function f(a, b)\\n    return a[b]\\n  end\\nend\\n')\n"))
        self.assertEqual(r["status"], "fail")
        self.assertIn(deob.TAMPER_LOOP, r["degraded"])

    def test_markers_behind_the_tamper_trap_are_dropped(self):
        import deadcode
        src = ("local trap, hang, loops\n"
               "hang = function()\n\tif x then\n\tend\n\n\twhile true do\n\tend\nend\n"
               "trap = function()\n\tn = 1\n\thang()\nend\n"
               "loops = function()\n\twhile true do\n\t\tbreak\n\tend\nend\n"
               "if bad then\n\ttrap()\n\tn = 2\n\terror(\"devirt: symbolic value store into proto array (at 1:2)\")\n"
               "else\n\terror(\"devirt: kept (at 3:4)\")\nend\n"
               "loops()\nerror(\"devirt: also kept (at 5:6)\")\n")
        self.assertEqual(deadcode.never_return(src.split("\n")), {"hang", "trap"})
        new, n = deadcode.prune(src)
        self.assertEqual(n, 1)
        self.assertNotIn("proto array", new)
        self.assertIn("kept (at 3:4)", new)
        self.assertIn("also kept", new)
        self.assertIn("\tn = 2\n", new)

    def test_devirt_markers_alone_are_no_result(self):
        only = ('-- Deobfuscated by x\n\nerror("devirt: arith on <open upvalues> 1 (at 29:4)")\n')
        self.assertTrue(deob.devirt_markers_only(only))
        stubs = ('local function luraph_runtime1(...)\n\terror("Luraph runtime function, not devirtualized")\n'
                 'end\n\nerror("devirt: symbolic next pc/mode: (r4 Add 1) / 237 (at 237:1972)")\n')
        self.assertTrue(deob.devirt_markers_only(stubs))
        self.assertFalse(deob.devirt_markers_only('print("hi")\nerror("devirt: x (at 1:1)")\n'))
        self.assertFalse(deob.devirt_markers_only('error("bad key")\n'))
        r = self.run_it(self.engine(
            "import sys\n"
            "open(sys.argv[2], 'w').write('error(\"devirt: compare nil 1 (at 3:4)\")\\n')\n"))
        self.assertEqual(r["status"], "fail")
        self.assertIn(deob.DEVIRT_ONLY, r["degraded"])

    def test_old_house_watermark_is_rebranded(self):
        f = self.tmp / "o.lua"
        f.write_text("-- Deobfuscated by VantaTools | discord.gg/UgJVasDnWE\n\nprint(1)\n", encoding="utf-8")
        self.assertTrue(deob.rebrand(f))
        self.assertTrue(f.read_text(encoding="utf-8").startswith(deob.WATERMARK))

    def test_sandbox_patches_registered(self):
        names = {name for _k, name, _s in deob.PATCHES}
        for key in ("luraph-rs", "luraph15", "luraph14", "luraph-py"):
            self.assertIn(f"{key}-sandbox.patch", names)
            text = (deob.PATCH_DIR / f"{key}-sandbox.patch").read_text(encoding="utf-8", errors="replace")
            for mark in ("[vanta] executor API stubs", "[vanta] output-like globals",
                         "[vanta] readable loadstring stage", "[vanta] identifier-only globals",
                         "[vanta] Roblox errors where obfuscators probe"):
                self.assertIn(mark, text, f"{key}: {mark}")

    def test_fallback_is_never_ok(self):
        e = self.engine("import sys\n"
                        "if '--fb' in sys.argv: open(sys.argv[2], 'w').write('z' * 500)\n"
                        "else: sys.exit(1)\n",
                        fallback_args=["{in}", "{out}", "--fb"])
        r = self.run_it(e)
        self.assertEqual((r["status"], r["mode"]), ("partial", "fallback"))

    def test_engine_admitting_failure_is_partial(self):
        r = self.run_it(self.engine(
            "import sys; open(sys.argv[2], 'w').write('-- x ' * 50)\n"
            "print('[*] run status: script error: boom')"))
        self.assertEqual(r["status"], "partial")
        self.assertIn("replay hit a script error", r["degraded"])

    def test_virtualized_leftovers_are_partial(self):
        r = self.run_it(self.engine(
            "import sys; open(sys.argv[2], 'w').write('error(\"x, not devirtualized\") ' * 9)"))
        self.assertEqual(r["status"], "partial")

    def test_zero_unlifted_blocks_is_clean(self):
        r = self.run_it(self.engine(
            "import sys; open(sys.argv[2], 'w').write('-- x ' * 50)\n"
            "print('1 functions, 0 unlifted blocks')"))
        self.assertEqual(r["status"], "ok")

    def test_devirt_error_blocks_are_partial(self):
        r = self.run_it(self.engine(
            "import sys; open(sys.argv[2], 'w').write('local a = 1\\n' * 40 + "
            "'error(\"devirt: symbolic register store (at 0:98)\")\\n')"))
        self.assertEqual(r["status"], "partial")
        self.assertTrue(any("devirt" in d for d in r["degraded"]))

    def test_foreign_watermark_is_replaced(self):
        r = self.run_it(self.engine(
            "import sys; open(sys.argv[2], 'w').write("
            "'-- Deobfuscated by 2zvh | discord.gg/syncrypt\\n\\nlocal a = 1\\n' * 1 + 'print(a)\\n' * 30)"))
        text = Path(r["primary"]).read_text(encoding="utf-8")
        self.assertTrue(text.startswith(deob.WATERMARK + "\n"))
        self.assertNotIn("2zvh", text)
        self.assertIn("local a = 1", text)

    def test_moonveil_credit_block_is_replaced(self):
        r = self.run_it(self.engine(
            "import sys; open(sys.argv[2], 'w').write("
            "'--[[\\n\\ndeobfuscated by Axomic moonveil deobfuscator\\n\\nour discord server : x\\n\\n]]\\n\\n'"
            " + 'print(1)\\n' * 30)"))
        text = Path(r["primary"]).read_text(encoding="utf-8")
        self.assertTrue(text.startswith(deob.WATERMARK))
        self.assertNotIn("Axomic", text)
        self.assertIn("print(1)", text)

    def test_new_engines_registered(self):
        for key in ("ironbrew2", "moonveil"):
            self.assertIn(key, deob.ENGINES)
            self.assertIn(key, deob.AUTO_ORDER)
        ib2 = ("local C=string.byte;local T=string.char;local B=string.sub;local Q=table.concat;"
               "local c=table.insert;local P=math.ldexp;local I=getfenv or function()return _ENV end;"
               "local function M(C)local l,n,D=\"\",\"\",{}local o=256;")
        self.assertEqual(deob.fingerprint(ib2)[0][0], "ironbrew2")
        self.assertEqual(deob.fingerprint("--[[\n\ndiscord.gg/25ms\n\n--]]\nreturn 1")[0][0], "prometheus")

    def test_timeout(self):
        r = self.run_it(self.engine("import time; time.sleep(30)"), timeout=1)
        self.assertEqual((r["status"], r["exit"]), ("fail", -9))


class NativeEngineTests(unittest.TestCase):
    """kind="native": a prebuilt binary run directly, {root} in env."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.e = deob.Engine(key="n", name="n", target="n", kind="native", root=str(self.tmp),
                             entry="bin/tool{exe}", build_dir="proj",
                             args=["{in}", "-o", "{out}"], env={"DEOB_ROOT": "{root}"})

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_missing_binary_is_not_ready(self):
        ok, why = deob.engine_ready(self.e)
        self.assertFalse(ok)
        self.assertIn("not built", why)

    def test_runs_binary_directly(self):
        exe = self.tmp / "bin" / ("tool" + deob.EXE)
        exe.parent.mkdir()
        exe.write_bytes(b"")
        self.assertTrue(deob.engine_ready(self.e)[0])
        cmd = deob.build_command(self.e, Path("a.lua"), Path("b.lua"), self.tmp)
        self.assertEqual(cmd, [str(exe), "a.lua", "-o", "b.lua"])
        self.assertEqual(deob.engine_env(self.e)["DEOB_ROOT"], str(self.tmp))

    def test_dotnet_launch(self):
        e = deob.Engine(key="d", name="d", target="d", kind="dotnet", root=str(self.tmp),
                        entry="Tool.csproj", args=["{in}"])
        real = deob.dotnet_exe
        try:
            for built, head in ((Path("b/Tool.dll"), ["dotnet", str(Path("b/Tool.dll"))]),
                                (Path("b/Tool"), [str(Path("b/Tool"))]),        # linux publish
                                (Path("b/Tool.exe"), [str(Path("b/Tool.exe"))])):
                deob.dotnet_exe = lambda _e, p=built: p
                self.assertEqual(deob.build_command(e, Path("a.lua"), Path("o"), self.tmp),
                                 head + ["a.lua"])
        finally:
            deob.dotnet_exe = real

    def test_self_contained_dotnet_needs_no_runtime(self):
        e = deob.Engine(key="d", name="d", target="d", kind="dotnet", root=str(self.tmp),
                        entry="Tool.csproj", args=["{in}"])
        real_exe, real_which = deob.dotnet_exe, deob.shutil.which
        try:
            deob.shutil.which = lambda tool: None if tool == "dotnet" else real_which(tool)
            deob.dotnet_exe = lambda _e: Path("b/Tool")
            self.assertTrue(deob.engine_ready(e)[0])
            deob.dotnet_exe = lambda _e: Path("b/Tool.dll")
            self.assertEqual(deob.engine_ready(e), (False, "dotnet not on PATH"))
            # the registry must not hard-require dotnet either
            ms = deob.ENGINES["moonsec"]
            deob.dotnet_exe = lambda _e: Path("b/MoonsecDeobfuscator")
            if deob.engine_root(ms).is_dir():
                self.assertNotEqual(deob.engine_ready(ms)[1], "dotnet not on PATH")
        finally:
            deob.dotnet_exe, deob.shutil.which = real_exe, real_which

    def test_engine_timeout(self):
        self.assertEqual(deob.engine_timeout(self.e, None), deob.DEFAULT_TIMEOUT)
        self.assertEqual(deob.engine_timeout(deob.ENGINES["luraph_rs"], None), 600)
        self.assertEqual(deob.engine_timeout(deob.ENGINES["luraph_rs"], 30.0), 30.0)

    def test_root_env_does_not_need_luau(self):
        self.assertFalse(self.e.needs_luau)
        self.assertFalse(deob.ENGINES["luraph_rs"].needs_luau)


class CliTests(unittest.TestCase):
    def cli(self, *args):
        return subprocess.run([sys.executable, str(ROOT / "deob.py"), *args],
                              capture_output=True, text=True, encoding="utf-8")

    def test_list_json(self):
        import json
        r = self.cli("list", "--json")
        self.assertEqual(r.returncode, 0)
        self.assertEqual(len(json.loads(r.stdout)), len(deob.ENGINES))

    def test_unknown_engine(self):
        r = self.cli("run", __file__, "-e", "nope")
        self.assertEqual(r.returncode, 2)

    def test_missing_file(self):
        self.assertEqual(self.cli("detect", "does-not-exist.lua").returncode, 2)


if __name__ == "__main__":
    unittest.main()
