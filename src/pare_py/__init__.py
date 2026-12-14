from __future__ import annotations

import sys

__version__ = "0.0.1"


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if "--version" in args or "-V" in args:
        print(f"pare-py {__version__}")
        return 0
    print("pare-py 0.0.1 (spec stub — see https://github.com/pare-dev/pare-spec)")
    return 0
