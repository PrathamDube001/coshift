"""Main entry point for coshift when run as `python -m coshift`."""

import sys

from coshift.cli import main

if __name__ == "__main__":
    sys.exit(main())
