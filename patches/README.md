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

Measured on the sample set (luraph15, 9 samples): v15.0 outputs went from
~1.3 KB stubs to up to 299 KB of devirtualized code; v15.1 / v15.2 went from
empty files to the behaviour trace up to Luraph's anti-tamper loop.
