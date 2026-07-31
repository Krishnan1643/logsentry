"""
colors.py

Tiny ANSI color helper. Deliberately not using an external library
like `rich` or `colorama` here - the goal is a tool that installs
with zero heavy dependencies and still looks good in a terminal.
Falls back to plain text automatically if output isn't a real TTY
(e.g. piped into a file or another program).
"""

import sys

_ENABLED = sys.stdout.isatty()

CODES = {
    "red": "31", "green": "32", "yellow": "33",
    "blue": "34", "magenta": "35", "cyan": "36",
    "bold": "1", "dim": "2",
}


def c(text: str, *styles: str) -> str:
    if not _ENABLED or not styles:
        return text
    codes = ";".join(CODES[s] for s in styles if s in CODES)
    return f"\033[{codes}m{text}\033[0m"
