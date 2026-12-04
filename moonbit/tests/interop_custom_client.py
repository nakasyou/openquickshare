"""Use environment-supplied OAuth credentials with the existing Google account.

Credentials are read locally and never printed. This verifies client selection and
refresh/RPC behavior; it does not create a separate Google OAuth client.
"""
import os
from pathlib import Path
import subprocess
import sys

root = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(root))
from openquickshare.windows_credentials import read_client

client_id, client_secret = read_client()
env = {**os.environ, 'OQS_CLIENT_ID': client_id,
       'OQS_CLIENT_SECRET': client_secret, 'OQS_WINDOWS_EXE': '/nonexistent'}
result = subprocess.run([str(root / 'moonbit/scripts/openquickshare'), 'account-info'],
                        env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                        timeout=30)
if result.returncode or b'Capability count:' not in result.stdout:
    raise RuntimeError('Environment-configured OAuth client failed to fetch account info')
print('Environment-configured OAuth client refreshed and fetched Google account info.')
