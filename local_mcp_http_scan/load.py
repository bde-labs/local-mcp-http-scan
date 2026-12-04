"""Read source files without following symbolic links."""
import os
from dataclasses import dataclass
from typing import Callable, List, Optional, Tuple
from .classify import Finding


@dataclass
class Snapshot:
    files: List[Tuple[str, str]]
    notes: List[Finding]


def _read(path: str) -> bytes:
    with open(path, 'rb') as source:
        return source.read(1048577)


def load_folder(root: str, is_symlink: Callable[[str], bool] = os.path.islink, read_bytes: Optional[Callable[[str], bytes]] = None) -> Snapshot:
    files = []  # type: List[Tuple[str, str]]
    notes = []  # type: List[Finding]
    reader = read_bytes if read_bytes is not None else _read
    skipped = {'node_modules', '.git', '.hg', '.svn', '__pycache__', '.venv', 'venv', '.tox',
               '.pytest_cache', '.mypy_cache', '.ruff_cache', '.cache', '.yarn', '.pnpm-store'}

    pending = [(root, '')]  # type: List[Tuple[str, str]]
    while pending:
        folder, relative = pending.pop()
        with os.scandir(folder) as entries:
            for entry in entries:
                path = os.path.join(folder, entry.name)
                display = relative + '/' + entry.name if relative else entry.name
                if is_symlink(path):
                    continue
                if entry.is_dir(follow_symlinks=False):
                    if entry.name not in skipped:
                        pending.append((path, display))
                elif entry.is_file(follow_symlinks=False):
                    name = entry.name.lower()
                    if not name.endswith(('.py', '.ts', '.js', '.mts', '.cts', '.mjs', '.cjs')) or name.endswith('.d.ts'):
                        continue
                    data = reader(path)
                    if len(data) > 1048576:
                        notes.append(Finding(display, 0, 'too-large', 'file is over 1 MiB; not scanned'))
                        continue
                    if data.startswith(b'\xef\xbb\xbf'):
                        data = data[3:]
                    try:
                        text = data.decode('utf-8')
                    except UnicodeDecodeError:
                        notes.append(Finding(display, 0, 'not-utf8', 'file is not valid UTF-8; not scanned'))
                    else:
                        files.append((display, text))

    return Snapshot(files, notes)
