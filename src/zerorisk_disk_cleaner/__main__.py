"""Module entrypoint for `python -m zerorisk_disk_cleaner`."""

import sys

from .cli import main

if __name__ == "__main__":
    sys.exit(main())
