#!/usr/bin/env python3
"""Copy the published schemas from the product checkout, or check the copies.

    sync.py [--check] [--from DIR]

The schemas are published at docs.arxyne.com, and each record's `$id` names one.
This repository holds copies, not originals. Without ``--check``, the script
replaces each copy that differs from its source. With ``--check``, it fails if
any copy differs, so the copies match the source byte for byte.
"""

from __future__ import annotations
import argparse
import shutil
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
VERSIONS = ("1.0", "1.1")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--check", action="store_true", help="fail when a copy differs from the source")
    parser.add_argument("--from", dest="source", default=HERE.parent / "Arxyne", type=Path)
    args = parser.parse_args()
    source = args.source / "docs" / "rsr"

    drift = []
    for version in VERSIONS:
        src = source / version / "schema.json"
        dst = HERE / "schema" / f"{version}.json"
        if not src.is_file():
            print(f"rsr/{version}: no schema at {src}", file=sys.stderr)
            return 2
        same = src.read_bytes() == dst.read_bytes()
        if same:
            print(f"rsr/{version}: in sync")
        elif args.check:
            drift.append(f"rsr/{version}: {dst} differs from {src}")
        else:
            shutil.copyfile(src, dst)
            print(f"rsr/{version}: copied {src.name} over {dst.name}")
    for line in drift:
        print(line, file=sys.stderr)
    return 1 if drift else 0


if __name__ == "__main__":
    sys.exit(main())
