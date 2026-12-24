# Engine patches

Fixes for bugs found by running the vendored engines on real samples
([terrorlua/obfuscator-samples](https://github.com/terrorlua/obfuscator-samples)).
`_engines/` is not tracked, so the fixes live here and are applied with:

```bash
python deob.py patch     # also runs as part of `python deob.py setup`
```

Applying is idempotent: a patch that is already in place is reported as
`already`, one that does not fit your copy of the engine as `conflict` (your
files are left untouched).

| patch | engine | what it fixes |
|---|---|---|
| `luraph15.patch` | `luraph15` | **1.** the dispatch-local hook stored `__PF[G]` while `G` was still nil (`local G,N;`), aborting every v15.0-v15.2 replay with `Script:3: table index is nil`; the v3 fallback now only fires when the first local actually has a value. **2.** v15.1+ makers `return function(...) <vm> end` instead of assigning it: the closure is now wrapped as `__MK(fn, proto, tag, {captures})` (JS and Python sides, same tag positions). **3.** a lift that recovered no code no longer overwrites the behaviour trace with an empty file. |
| `luaobfuscator-watermark.patch` | `luaobfuscator` | output header |
| `ironveil-watermark.patch` | `ironveil` | output header |
| `prometheus-parser.patch` | `prometheus` | `blockEnds()` referenced an undefined `BLOCK_TERMINATORS`: any bare `return` threw, and inside detection that surfaced as "not prometheus" (every 25ms-branded file was refused). |
| `ironbrew2.patch` | `ironbrew2` | non-interactive CLI (`<in> -o <out.luac>`, normal pass then max-cflow); super-opcodes: no longer drops non-bare locals / consumes the shared operation list / localises loop-body assignments; NLua long-vs-double unboxing; protos and instructions read in key order (IB2 tables are 0-based, `lua_next` returned element 0 last so every CLOSURE pointed one proto off); test-flip solver only undoes the real `COND; JMP pc+3; JMP far` shape (`&&` -> `||`); TEST/TESTSET jump references; CALL B1C2 sign bug; KAC constant read from OP_A; constants deduplicated by value and RK-referenced ones placed first (< 256); real max stack size, upvalue counts and vararg flag in the header; unused operands zeroed. Before: 1/6 terrorlua IronBrew2 samples, none loadable by Lua 5.1. After: 6/6 pass `luaG_checkcode` and decompile with unluac 1.3.0. |
| `moonveil-launcher.patch` | `moonveil` | adds `run_moonveil.py` so the package (which re-spawns itself with `python -m moonveil`) runs as a deob.py engine |

Measured on the sample set (luraph15, 9 samples): v15.0 outputs went from
~1.3 KB stubs to up to 299 KB of devirtualized code; v15.1 / v15.2 went from
empty files to the behaviour trace up to Luraph's anti-tamper loop.
