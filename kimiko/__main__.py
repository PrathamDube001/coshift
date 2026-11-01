"""Main entry point for kimiko when run as `python -m kimiko`."""

import sys

from kimiko.cli import main

if __name__ == "__main__":
    sys.exit(main())
