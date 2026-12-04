"""QR sender remains available for BLE if LAN discovery is unavailable."""
import os
from pathlib import Path
import subprocess
import tempfile
import time

root = Path(__file__).resolve().parents[2]
binary = root / 'moonbit/_build/native/debug/build/cmd/qr/qr.exe'
with tempfile.TemporaryDirectory(prefix='oqs-no-avahi-') as tmp:
    base = Path(tmp)
    browse = base / 'avahi-browse'
    browse.write_text('#!/bin/sh\nexit 1\n')
    browse.chmod(0o700)
    file = base / 'file.txt'
    file.write_text('QR fallback test\n')
    env = os.environ.copy()
    env['PATH'] = tmp + os.pathsep + env['PATH']
    with (base / 'stdout').open('wb') as stdout, (base / 'stderr').open('wb') as stderr:
        process = subprocess.Popen([str(binary), str(file)], stdout=stdout, stderr=stderr, env=env)
        try:
            deadline = time.monotonic() + 8
            while time.monotonic() < deadline:
                if process.poll() is not None:
                    raise RuntimeError('QR sender exited when LAN discovery failed')
                stderr.flush()
                if b'LAN discovery unavailable; continuing with BLE.' in (base / 'stderr').read_bytes():
                    print('QR sender continues after LAN discovery failure.')
                    break
                time.sleep(0.1)
            else:
                raise RuntimeError('LAN discovery fallback was not observed')
        finally:
            process.terminate()
            process.wait(timeout=5)
