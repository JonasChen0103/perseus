"""python3 -m perseus.worker starts the tool server. It takes no arguments."""

import sys

from .server import main

if __name__ == "__main__":
    # A second server would take the socket away from the one that is running.
    if sys.argv[1:]:
        sys.exit("usage: python3 -m perseus.worker  (its self-checks are tests now: python3 -m pytest tests/worker)")
    main()
