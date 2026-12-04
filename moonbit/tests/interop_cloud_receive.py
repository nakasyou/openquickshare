"""Verify MoonBit cloud receiver with real Google cloud and Python sender."""
import subprocess,sys,tempfile
from pathlib import Path
root=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(root))
from openquickshare.windows_credentials import read_client
from openquickshare.credentials import load_refresh_token,refresh_access_token
from openquickshare.cloud_transfer import send_files
exe=root/'moonbit/_build/native/debug/build/cmd/cloud_receive/cloud_receive.exe'
windows=root/'workspaces/windows/extracted/NearbyShareExe'
cid,secret=read_client()
token=refresh_access_token(cid,secret,load_refresh_token(cid))['access_token']
with tempfile.TemporaryDirectory(prefix='oqs-cloud-receive-test-') as tmp:
 p=Path(tmp)
 expected={'large.bin':bytes(range(256))*4100,'small.txt':b'cloud reception test\n'}
 for name,data in expected.items():(p/name).write_bytes(data)
 link=send_files(token,[p/n for n in expected])
 out=p/'received'
 out.mkdir()
 (out/'existing.txt').write_text('keep this file')
 proc=subprocess.run([str(root/'moonbit/scripts/run-native'),str(exe),str(windows),str(out)],input=link+'\n',text=True,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=180)
 if proc.returncode:raise RuntimeError('MoonBit receiver failed: '+proc.stdout[-1500:]+proc.stderr[-1500:])
 assert {name:(out/name).read_bytes() for name in expected}==expected
 assert (out/'existing.txt').read_text()=='keep this file'
 print('Google cloud receiver: two Python-shared files decrypted and verified, including multi-segment data.')
