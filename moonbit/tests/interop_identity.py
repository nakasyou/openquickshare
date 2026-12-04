"""Check MoonBit-generated synthetic identity using Python cryptography."""
import hashlib,hmac,subprocess,sys,tempfile
from pathlib import Path
from cryptography.hazmat.primitives import serialization,hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
root=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(root))
from openquickshare.certificates import public_certificate_type
from openquickshare.private_identity import metadata_type,decrypt_metadata
from openquickshare.key_derivation import hkdf_sha256
secret=bytes(range(32)); metadata_key=bytes(range(14))
template=public_certificate_type()(secret_id=hashlib.sha256(secret).digest(),authenticity_key=secret,public_key=b'placeholder',metadata_key=metadata_key,metadata_key_tag=hmac.new(bytes(32),metadata_key,hashlib.sha256).digest(),for_self_share=True)
template.start_time.seconds=1;template.end_time.seconds=100000
template.encrypted_metadata=AESGCM(hkdf_sha256(metadata_key,b'',b'',32)).encrypt(hkdf_sha256(secret,b'',b'',12),metadata_type()(field_1=b'Phone',field_4=b'should-be-removed',field_6=b'owner@example.test').SerializeToString(),None)
with tempfile.TemporaryDirectory(prefix='oqs-identity-test-') as tmp:
 p=Path(tmp);(p/'input').write_bytes(template.SerializeToString())
 subprocess.run([str(root/'moonbit/_build/native/debug/build/cmd/identity_vector/identity_vector.exe'),str(p/'input'),str(p/'certificate'),str(p/'key')],check=True)
 cert=public_certificate_type().FromString((p/'certificate').read_bytes())
 private=serialization.load_der_private_key((p/'key').read_bytes(),password=None)
 assert private.public_key().public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)==cert.public_key
 metadata=decrypt_metadata(cert)
 assert metadata.field_1==b'Test PC' and metadata.field_6==b'owner@example.test' and not metadata.field_4
 assert cert.start_time.seconds==100 and cert.end_time.seconds==10000
 private.public_key().verify(private.sign(b'proof',ec.ECDSA(hashes.SHA256())),b'proof',ec.ECDSA(hashes.SHA256()))
 print('Python verified MoonBit-generated certificate, private key and encrypted metadata.')
