"""Entry script for packaging the desktop app (PyInstaller) or double-click use.

Same as ``python -m logichound.gui``.
"""
import sys

from logichound.gui import main

if __name__ == "__main__":
    sys.exit(main())
