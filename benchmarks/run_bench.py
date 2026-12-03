"""Run the installed offline benchmark from a checkout."""

import sys

from mcp_sandbox_guard.cli import main

if __name__ == "__main__":
    raise SystemExit(main(["benchmark", *sys.argv[1:]]))
