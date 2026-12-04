"""Read the OAuth desktop client embedded in the user-provided Windows EXE."""
from pathlib import Path
import re

DEFAULT_EXE = Path(__file__).resolve().parent.parent / 'workspaces/windows/extracted/NearbyShareExe'


def read_client(exe: Path = DEFAULT_EXE) -> tuple[str, str]:
    data = exe.read_bytes()
    pattern = rb'([0-9]+-[a-z0-9]+\.apps\.googleusercontent\.com)\x00(GOCSPX-[A-Za-z0-9_-]+)\x00'
    matches = list(re.finditer(pattern, data))
    if len(matches) != 1:
        raise ValueError('expected exactly one OAuth client in the Windows executable')
    match = matches[0]
    return match.group(1).decode('ascii'), match.group(2).decode('ascii')
