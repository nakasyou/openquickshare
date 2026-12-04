import base64
import hashlib
import unittest
from unittest.mock import patch
import urllib.request
import threading
from urllib.parse import parse_qs, urlsplit
from openquickshare.oauth import OAuthAttempt

class OAuthTests(unittest.TestCase):
    def setUp(self):
        self.attempt = OAuthAttempt.create('client', 'http://127.0.0.1:1234/callback', ('scope',))

    def test_pkce(self):
        q = parse_qs(urlsplit(self.attempt.authorization_url()).query)
        expected = base64.urlsafe_b64encode(hashlib.sha256(self.attempt.verifier.encode()).digest()).rstrip(b'=').decode()
        self.assertEqual(q['code_challenge'], [expected])
        self.assertEqual(q['state'], [self.attempt.state])

    def test_callback(self):
        self.assertEqual(self.attempt.validate_callback('/callback?state=' + self.attempt.state + '&code=abc'), 'abc')
        for path in ('/callback?state=wrong&code=abc', '/other?state=' + self.attempt.state + '&code=abc', '/callback?state=' + self.attempt.state + '&code=a&code=b'):
            with self.assertRaises(ValueError):
                self.attempt.validate_callback(path)

    def test_loopback_flow(self):
        from openquickshare.oauth import authorize
        def fake_open(url):
            q = parse_qs(urlsplit(url).query)
            callback = q['redirect_uri'][0] + '?state=' + q['state'][0] + '&code=test-code'
            def visit():
                with urllib.request.urlopen(callback, timeout=5) as response:
                    self.assertEqual(response.status, 200)
            threading.Thread(target=visit, daemon=True).start()
            return True
        with patch('openquickshare.oauth.webbrowser.open', side_effect=fake_open), patch.object(OAuthAttempt, 'exchange', return_value={'access_token':'test'}) as exchange:
            self.assertEqual(authorize('test-client', timeout=5), {'access_token':'test'})
            self.assertEqual(exchange.call_args.args[0], 'test-code')

if __name__ == '__main__':
    unittest.main()
