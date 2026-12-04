"""Store the Google refresh token in the desktop secret service."""
from __future__ import annotations
import json
import ssl
import certifi
import urllib.parse
import urllib.request
import keyring
from .oauth import TOKEN_URL

SERVICE='openquickshare.google.oauth'


def save_refresh_token(client_id: str, token: str) -> None:
    if not token: raise ValueError('Google did not return a refresh token')
    keyring.set_password(SERVICE,client_id,token)


def load_refresh_token(client_id: str) -> str | None:
    return keyring.get_password(SERVICE,client_id)


def refresh_access_token(client_id: str, client_secret: str, refresh_token: str) -> dict:
    fields={'client_id':client_id, 'client_secret':client_secret, 'refresh_token':refresh_token,
            'grant_type':'refresh_token'}
    request=urllib.request.Request(TOKEN_URL,data=urllib.parse.urlencode(fields).encode(),
                                   headers={'Accept':'application/json'})
    with urllib.request.urlopen(request,timeout=20,context=ssl.create_default_context(cafile=certifi.where())) as response:
        token=json.load(response)
    if not isinstance(token,dict) or not token.get('access_token'):
        raise ValueError('Google did not return an access token')
    return token
