"""The terminal mark is self-contained, including in an extracted installer."""

import os
import shutil
import sys


BANNER = '''                .-"""-.
              .'  .-.  `---.     fledglet
             /          .-'
           .'          /
   ___..--'           |          small installer. complete freedom.
   `.                /
     `-.          .-'
        `--.__.--'               made for FreeBSD
           /  \\'''
COMPACT = "fledglet  |  made for FreeBSD"
NARROW = "fledglet"


def banner_view(columns, rows, accent=None):
    """Leave a spare column and space below the bird for the first prompt."""
    lines = BANNER.splitlines()
    if rows < len(lines) + 6 or columns <= max(map(len, lines)):
        if columns <= len(NARROW) or rows < 3:
            return ""
        lines = [COMPACT if columns > len(COMPACT) else NARROW]
    margin = " " * ((columns - max(map(len, lines))) // 2)
    if accent:
        # Keep the text in the terminal foreground. Colour the bird or compact name.
        colour = f"\033[{accent}m"
        reset = "\033[0m"
        if len(lines) == 1:
            lines = [lines[0].replace(NARROW, colour + NARROW + reset)]
        else:
            # The supplied two-column mark starts its text at the wordmark.
            column = lines[1].index(NARROW)
            lines = [colour + line[:column] + reset + line[column:] for line in lines]
    return "\n" + "\n".join(margin + line for line in lines) + "\n"


def welcome():
    if not (sys.stdin.isatty() and sys.stdout.isatty()):
        return
    term = os.environ.get("TERM", "")
    accent = None
    if term not in ("", "dumb", "unknown") and not os.environ.get("NO_COLOR"):
        if os.environ.get("COLORTERM", "").lower() in ("truecolor", "24bit") or term.endswith("-direct"):
            accent = "38;2;186;214;96"
        elif "256color" in term:
            accent = "38;5;149"
        else:
            accent = "32"
    size = shutil.get_terminal_size((80, 24))
    rendered = banner_view(size.columns, size.lines, accent)
    if rendered:
        print(rendered, flush=True)
