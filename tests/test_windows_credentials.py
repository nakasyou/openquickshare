import tempfile
import unittest
from pathlib import Path
from openquickshare.windows_credentials import read_client

class WindowsCredentialsTests(unittest.TestCase):
    def test_extracts_unique_client(self):
        with tempfile.TemporaryDirectory() as tmp:
            exe=Path(tmp)/'test.exe'
            pair=b'1234-example.apps.googleusercontent.com\x00GOCSPX-test-secret\x00'
            exe.write_bytes(b'prefix\x00'+pair+b'suffix')
            self.assertEqual(read_client(exe),('1234-example.apps.googleusercontent.com','GOCSPX-test-secret'))
            exe.write_bytes(pair+pair)
            with self.assertRaises(ValueError): read_client(exe)
