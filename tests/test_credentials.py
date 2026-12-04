import io
import unittest
from unittest.mock import patch
from openquickshare.credentials import load_refresh_token, save_refresh_token, refresh_access_token


class CredentialTests(unittest.TestCase):
    def test_keyring_round_trip(self):
        with patch('openquickshare.credentials.keyring.set_password') as save, patch('openquickshare.credentials.keyring.get_password', return_value='refresh') as load:
            save_refresh_token('client', 'refresh')
            self.assertEqual(load_refresh_token('client'), 'refresh')
            save.assert_called_once_with('openquickshare.google.oauth', 'client', 'refresh')
            load.assert_called_once_with('openquickshare.google.oauth', 'client')

    def test_refresh(self):
        response = io.BytesIO(b'{"access_token":"access"}')
        with patch('openquickshare.credentials.urllib.request.urlopen', return_value=response) as request:
            self.assertEqual(refresh_access_token('client', 'secret', 'refresh')['access_token'], 'access')
            self.assertIn(b'grant_type=refresh_token', request.call_args.args[0].data)
