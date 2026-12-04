import os
import io
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from openquickshare.cloud_transfer import _bytes, _number, _fields, _encrypt_bytes, _decrypt_bytes, key_from_link, link_for_key
from openquickshare.cloud_transfer import receive_files
from openquickshare.cloud_crypto import sharing_id, encrypt_attachment

class CloudTransferTests(unittest.TestCase):
    def test_link_roundtrip(self):
        key=os.urandom(32)
        self.assertEqual(key_from_link(link_for_key(key)),key)
        with self.assertRaises(ValueError):key_from_link('https://example.com/qrcode#key=invalid')

    def test_encrypted_metadata_roundtrip(self):
        key=os.urandom(32);metadata=_bytes(1,'example.txt')+_number(4,123)+_bytes(5,'text/plain')
        encrypted=_encrypt_bytes(metadata,key,'file-id','fileMetadataEncryption')
        decoded=_fields(_decrypt_bytes(encrypted,key,'file-id','fileMetadataEncryption'))
        self.assertEqual(decoded[1],[b'example.txt']);self.assertEqual(decoded[4],[123]);self.assertEqual(decoded[5],[b'text/plain'])

    def test_truncated_protobuf_is_rejected(self):
        with self.assertRaises(ValueError):_fields(b'\x0a\x05abc')

    @patch('openquickshare.cloud_transfer.CloudClient')
    def test_receive_waits_until_upload_is_ready(self, client):
        key=os.urandom(32)
        item=_bytes(1,'id')
        client.return_value.call_raw.return_value=b''
        client.return_value.find_sharing.side_effect=[_bytes(1,_bytes(2,item)), _bytes(1,_bytes(2,item+_bytes(7,'https://example.com')))]
        with self.assertRaisesRegex(ValueError, 'attachment is not ready'):
            receive_files('token',link_for_key(key), '/tmp', timeout=1, poll_interval=0.001)
        self.assertEqual(client.return_value.find_sharing.call_count,2)
        method,payload,sid=client.return_value.call_raw.call_args.args
        self.assertEqual(method,'RegisterReceiver')
        self.assertEqual(sid,sharing_id(key))
        request=_fields(payload); receiver=_fields(request[3][0])
        self.assertEqual(request[1],[sid.encode()])
        self.assertEqual(_fields(_decrypt_bytes(receiver[5][0],key,sid,'receiverMetadataEncryption'))[1],[b'OpenQuickShare'])
        self.assertEqual(client.return_value.find_sharing.call_args.args,(sid,receiver[1][0].decode()))
        client.return_value.close.assert_called_once()

    @patch('openquickshare.cloud_transfer.CloudClient')
    def test_receive_times_out_when_upload_is_not_ready(self, client):
        client.return_value.call_raw.return_value=b''
        client.return_value.find_sharing.return_value=_bytes(1,_bytes(2,_bytes(1,'id')))
        with self.assertRaises(TimeoutError):
            receive_files('token',link_for_key(os.urandom(32)), '/tmp', timeout=0)
        client.return_value.close.assert_called_once()

    @patch('openquickshare.cloud_transfer.urllib.request.build_opener')
    @patch('openquickshare.cloud_transfer.CloudClient')
    def test_failed_second_file_does_not_leave_partial_transfer(self, client, build_opener):
        key=os.urandom(32)
        attachments=[]
        for fid,name in [('first','first.txt'),('second','second.txt')]:
            meta=_bytes(1,_bytes(1,name))
            encrypted=_encrypt_bytes(meta,key,fid,'fileMetadataEncryption')
            attachments.append(_bytes(1,fid)+_number(3,3)+_bytes(7,'https://contribution.usercontent.google.com/file')+_bytes(8,encrypted))
        client.return_value.call_raw.return_value=_bytes(4,b''.join(_bytes(2,x) for x in attachments))
        ciphertext=io.BytesIO();encrypt_attachment(io.BytesIO(b'one'),ciphertext,key,'first')
        build_opener.return_value.open.side_effect=[io.BytesIO(ciphertext.getvalue()),io.BytesIO(b'bad ciphertext')]
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaises(ValueError):receive_files('token',link_for_key(key),directory)
            self.assertEqual(list(Path(directory).iterdir()),[])
