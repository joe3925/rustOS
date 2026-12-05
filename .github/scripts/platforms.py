import json
import sys
import tomllib
from pathlib import Path

if len(sys.argv) == 1:
    platforms = sorted(path.name for path in Path("platforms").glob("*.toml") if path.is_file())
    if not platforms:
        raise SystemExit("No platform definitions were found under platforms/.")
    print("platforms=" + json.dumps(platforms, separators=(",", ":")))
else:
    with Path(sys.argv[1]).open("rb") as source:
        platform = tomllib.load(source)
    target = platform["stub"]["target"]
    print(target)
    if platform["bootloader"]["firmware"] == "uefi":
        print(target.removesuffix("-unknown-none") + "-unknown-uefi")
