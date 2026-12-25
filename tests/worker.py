"""Unprivileged test adapter. Never installed."""
import sys
from frontforti import bridge

if __name__ == "__main__":
    sys.exit(bridge.run(0, sys.argv[1], lambda event: print(event, flush=True)))
