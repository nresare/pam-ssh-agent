#!/usr/bin/env python3
"""List vendored crates using Noble's manifest-based inclusion rule."""

import json
import os
from pathlib import Path
import subprocess
import sys


def vendored_sources(directory):
    sources = []
    for crate in directory.iterdir():
        manifest = crate / "Cargo.toml"
        if not crate.is_dir() or not manifest.is_file():
            continue
        result = subprocess.run(
            ["cargo", "metadata", "--manifest-path", str(manifest),
             "--no-deps", "--format-version", "1"],
            check=True, capture_output=True, text=True,
        )
        package = json.loads(result.stdout)["packages"][0]
        sources.append(f"{package['name']}@{package['version']}")
    return sorted(sources)



def main():
    expected = vendored_sources(Path("vendor"))
    formatted = ", ".join(expected)
    print(formatted)
    return 0


if __name__ == "__main__":
    sys.exit(main())
