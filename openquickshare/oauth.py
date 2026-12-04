"""OAuth authorization-code flow inferred from the Windows executable."""
from __future__ import annotations

import base64
import hashlib
import http.server
import json
import ssl
import certifi
import secrets
import threading
import urllib.error
import urllib.parse
import urllib.request
import webbrowser
from dataclasses import dataclass

AUTH_URL = 'https://accounts.google.com/o/oauth2/auth'
TOKEN_URL = 'https://oauth2.googleapis.com/token'
NEARBY_SCOPES = ('https://www.googleapis.com/auth/nearbysharing-pa',
                 'https://www.googleapis.com/auth/nearbysharingsdk')


@dataclass(frozen=True)
class OAuthAttempt:
    client_id: str
    redirect_uri: str
    state: str
    verifier: str
    scopes: tuple[str, ...]

    @classmethod
    def create(cls, client_id: str, redirect_uri: str, scopes: tuple[str, ...]) -> 'OAuthAttempt':
        if not client_id or not scopes:
            raise ValueError('client ID and at least one scope are required')
        return cls(client_id, redirect_uri, secrets.token_urlsafe(32), secrets.token_urlsafe(64), scopes)

    def authorization_url(self) -> str:
        challenge = base64.urlsafe_b64encode(hashlib.sha256(self.verifier.encode('ascii')).digest()).rstrip(b'=').decode('ascii')
        return AUTH_URL + '?' + urllib.parse.urlencode({
            'client_id': self.client_id, 'redirect_uri': self.redirect_uri,
            'response_type': 'code', 'scope': ' '.join(self.scopes),
            'state': self.state, 'code_challenge': challenge,
            'code_challenge_method': 'S256', 'access_type': 'offline', 'prompt': 'consent',
        })

    def validate_callback(self, path: str) -> str:
        url = urllib.parse.urlsplit(path)
        if url.path != '/callback':
            raise ValueError('unexpected callback path')
        params = urllib.parse.parse_qs(url.query, keep_blank_values=True)
        if len(params.get('state', [])) != 1 or not secrets.compare_digest(params['state'][0], self.state):
            raise ValueError('OAuth state mismatch')
        if 'error' in params:
            raise ValueError('authorization denied: ' + params['error'][0])
        if len(params.get('code', [])) != 1 or not params['code'][0]:
            raise ValueError('missing or ambiguous authorization code')
        return params['code'][0]

    def exchange(self, code: str, client_secret: str = '') -> dict:
        data = {'client_id': self.client_id, 'code': code, 'code_verifier': self.verifier,
                'grant_type': 'authorization_code', 'redirect_uri': self.redirect_uri}
        if client_secret:
            data['client_secret'] = client_secret
        req = urllib.request.Request(TOKEN_URL, data=urllib.parse.urlencode(data).encode(),
                                     headers={'Accept': 'application/json'})
        with urllib.request.urlopen(req, timeout=20, context=ssl.create_default_context(cafile=certifi.where())) as response:
            result = json.load(response)
        if not isinstance(result, dict) or not result.get('access_token'):
            raise ValueError('token response did not contain an access token')
        return result


def authorize(client_id: str, client_secret: str = '', timeout: int = 600, scopes: tuple[str, ...] = NEARBY_SCOPES) -> dict:
    """Open a browser, accept one valid loopback callback and exchange its code.

    Tokens are returned only in memory; this function does not persist or print them.
    """
    event = threading.Event()
    result: dict[str, str] = {}

    class Callback(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            try:
                code = attempt.validate_callback(self.path)
            except ValueError as exc:
                if str(exc).startswith('authorization denied:'):
                    result['error'] = str(exc)
                    self.send_error(400, 'Authorization denied')
                    event.set()
                else:
                    self.send_error(400, 'Invalid OAuth callback')
                return
            result['code'] = code
            self.send_response(200)
            self.send_header('Content-Type', 'text/plain; charset=utf-8')
            self.end_headers()
            self.wfile.write(b'Authorization received. You can close this window.')
            event.set()

        def log_message(self, format: str, *args: object) -> None:
            pass  # Never log authorization codes.

    with http.server.ThreadingHTTPServer(('127.0.0.1', 0), Callback) as server:
        server.daemon_threads = True
        attempt = OAuthAttempt.create(client_id, f'http://127.0.0.1:{server.server_port}/callback', scopes)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        url = attempt.authorization_url()
        print('Open this URL in a browser:', url, flush=True)
        webbrowser.open(url)
        try:
            if not event.wait(timeout):
                raise TimeoutError('OAuth callback timed out')
        finally:
            server.shutdown()
            thread.join()
    if 'error' in result:
        raise ValueError(result['error'])
    return attempt.exchange(result['code'], client_secret)
