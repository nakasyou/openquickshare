"""Verify MoonBit cloud sender against the existing Python cloud receiver.
Creates a short-lived Google sharing containing test data only.
"""
import subprocess, sys, tempfile
from pathlib import Path
root=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(root))
from openquickshare.windows_credentials import read_client
from openquickshare.credentials import load_refresh_token,refresh_access_token
from openquickshare.cloud_transfer import receive_files
exe=root/'moonbit/_build/native/debug/build/cmd/cloud_send/cloud_send.exe'
windows=root/'workspaces/windows/extracted/NearbyShareExe'
with tempfile.TemporaryDirectory(prefix='oqs-cloud-verify-') as directory:
 p=Path(directory)
 expected={'large.bin':bytes(range(256))*4100,'small.bin':b'small cloud file\n'}
 for name,data in expected.items(): (p/name).write_bytes(data)
 received=p/'received'
 cmd=[str(root/'moonbit/scripts/run-native'),str(exe),str(windows),*[str(p/n) for n in expected]]
 result=subprocess.run(cmd,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,timeout=180)
 if result.returncode: raise RuntimeError('MoonBit cloud sender failed: '+result.stdout[-1500:]+result.stderr[-1500:])
 link=result.stdout.strip()
 if not link.startswith('https://quickshare.google/qrcode#key='): raise RuntimeError('invalid sharing link')
 cid,secret=read_client()
 token=refresh_access_token(cid,secret,load_refresh_token(cid))['access_token']
 receive_files(token,link,received)
 assert {name:(received/name).read_bytes() for name in expected}==expected
 print('Google cloud sharing: two files decrypted and verified, including a multi-segment file.')
