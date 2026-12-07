"""Command line entry point."""
import os
import sys
from typing import List, TextIO
from .load import load_folder
from .report import render, scan


def main(argv: List[str], stdout: TextIO, stderr: TextIO) -> int:
    if len(argv) != 1 or argv[0].startswith('-') or not os.path.isdir(argv[0]):
        stderr.write('error: expected a source directory\n')
        return 2
    try:
        snapshot = load_folder(argv[0])
        output, code = render(scan(snapshot), len(snapshot.files))
    except OSError:
        stderr.write('error: unable to read source directory\n')
        return 2
    stdout.write(output)
    return code


def main_cli() -> int:
    """Console-script entry point."""
    return main(sys.argv[1:], sys.stdout, sys.stderr)


if __name__ == '__main__':
    raise SystemExit(main(sys.argv[1:], sys.stdout, sys.stderr))
