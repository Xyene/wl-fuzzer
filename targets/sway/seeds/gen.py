#!/usr/bin/env python3
# Generate targets/sway/seeds/valid and meta.json from gen_sway.py.
import os
import shutil
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "../../../seeds/gen"))
import lib  # noqa: E402
lib.KEYMAP_SIZE = "$keymap_size"
import gen_sway  # noqa: E402,F401  (registers programs)

out = sys.argv[1] if len(sys.argv) > 1 else HERE
for d in ("valid", "invalid"):
    shutil.rmtree(os.path.join(out, d), ignore_errors=True)
meta = lib.write_all(out)
print(f"sway seeds: {len(meta)}")
