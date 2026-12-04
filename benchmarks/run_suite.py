"""Run the release acceptance suite from a checkout."""

import sys
from pathlib import Path

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
    from mcp_sandbox_guard.cli import msg_main

    raise SystemExit(msg_main(["benchmark", *sys.argv[1:]]))
