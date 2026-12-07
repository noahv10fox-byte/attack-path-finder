#!/usr/bin/env python3
"""Run the tool straight from a checkout: ``python apf.py run examples/posture.json``.

Once the package is installed the ``apf`` command is on PATH instead; this file
exists so the repository works without installing anything.
"""

from __future__ import annotations

import pathlib
import sys

_SRC = pathlib.Path(__file__).resolve().parent / "src"
if _SRC.is_dir():
    sys.path.insert(0, str(_SRC))

from attack_path_finder.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
