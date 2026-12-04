"""Experimental Google cloud sharing, interoperable format derived from Pixel."""
from __future__ import annotations
import base64
import http.client
import io
import mimetypes
import os
import secrets
import ssl
import tempfile
import time
import uuid
from pathlib import Path
from urllib.parse import urlsplit, parse_qs
import urllib.request
import certifi
import grpc
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from google.protobuf.internal.encoder import _VarintBytes
from google.protobuf.internal.decoder import _DecodeVarint
from .cloud_crypto import encrypt_attachment, decrypt_attachment, sharing_id
from .cloud_rpc import CloudClient

UPLOAD_HOST='quickshare.usercontent.google.com'
DOWNLOAD_HOST='contribution.usercontent.google.com'


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _bytes(n, value):
    if isinstance(value,str):value=value.encode('utf-8')
    return _VarintBytes(n*8+2)+_VarintBytes(len(value))+value


def _number(n,value):return _VarintBytes(n*8)+_VarintBytes(value)


def _fields(data):
    offset=0;result={}
    while offset<len(data):
        tag,offset=_DecodeVarint(data,offset);number=tag>>3;wire=tag&7
        if not number:raise ValueError('invalid field')
        if wire==2:
            length,offset=_DecodeVarint(data,offset)
            if length>len(data)-offset:raise ValueError('truncated cloud response')
            value=data[offset:offset+length];offset+=length
        elif wire==0:value,offset=_DecodeVarint(data,offset)
        else:raise ValueError('unsupported cloud response field')
        result.setdefault(number,[]).append(value)
    return result


def _encrypt_bytes(data,key,aad,label):
    output=io.BytesIO()
    encrypt_attachment(io.BytesIO(data),output,key,aad,label=label,segment_size=4096)
    return output.getvalue()


def _decrypt_bytes(data,key,aad,label):
    output=io.BytesIO()
    decrypt_attachment(io.BytesIO(data),output,key,aad,label=label,segment_size=4096)
    return output.getvalue()


def key_from_link(link):
    url=urlsplit(link)
    if url.scheme!='https' or url.hostname!='quickshare.google' or url.path!='/qrcode':
        raise ValueError('expected a Quick Share QR link')
    values=parse_qs(url.fragment).get('key',[])
    if len(values)!=1:raise ValueError('link must contain one key')
    value=values[0]
    try:key=base64.b64decode(value+'='*(-len(value)%4),altchars=b'-_',validate=True)
    except ValueError as exc:raise ValueError('invalid sharing key') from exc
    if len(key) not in (32,35):raise ValueError('invalid sharing key length')
    return key


def link_for_key(key):return 'https://quickshare.google/qrcode#key='+base64.urlsafe_b64encode(key).rstrip(b'=').decode('ascii')


def upload_file(token, encrypted, size):
    connection=http.client.HTTPSConnection(UPLOAD_HOST,timeout=60,context=ssl.create_default_context(cafile=certifi.where()))
    try:
        connection.putrequest('POST','/upload')
        for name,value in {'Authorization':'Bearer '+token,'X-Goog-Upload-Protocol':'raw',
                           'Content-Type':'application/octet-stream','Content-Length':str(size)}.items():
            connection.putheader(name,value)
        connection.endheaders()
        while chunk:=encrypted.read(1024*1024):connection.send(chunk)
        response=connection.getresponse();body=response.read(8193)
        if response.status not in (200,201):raise ConnectionError(f'cloud upload failed: HTTP {response.status}')
        if len(body)>8192:raise ValueError('invalid cloud upload response')
        location=body.decode('utf-8')
        if not location.startswith('/blobstore/prod/'):raise ValueError('invalid cloud upload location')
        return location.removeprefix('/blobstore/prod')
    finally:connection.close()


def send_files(token, paths, sender_name='OpenQuickShare'):
    paths=[Path(p).resolve(strict=True) for p in paths]
    if not paths or any(not p.is_file() for p in paths):raise ValueError('expected regular files')
    if len({p.name for p in paths})!=len(paths):raise ValueError('file names must be unique')
    # Android's QR metadata contains a two-byte version and compressed P-256 key.
    public=ec.generate_private_key(ec.SECP256R1()).public_key().public_bytes(Encoding.X962,PublicFormat.CompressedPoint)
    key=b'\x00\x00'+public;sid=sharing_id(key);client=CloudClient(token);created=False
    try:
        sender=_encrypt_bytes(_bytes(1,sender_name),key,sid,'senderMetadataEncryption')
        sharing=_bytes(1,sid)+_bytes(6,sender);items=[]
        for path in paths:
            fid=secrets.token_hex(16);size=path.stat().st_size
            mime=mimetypes.guess_type(path.name)[0] or 'application/octet-stream'
            metadata=_bytes(1,path.name)+_number(4,size)+_bytes(5,mime)
            encrypted_metadata=_encrypt_bytes(_bytes(1,metadata),key,fid,'fileMetadataEncryption')
            attachment=_bytes(1,fid)+_number(3,size)+_bytes(8,encrypted_metadata)+_number(9,1)+_bytes(10,mime)
            sharing+=_bytes(2,attachment);items.append((path,fid,size))
        client.call_raw('CreateSharing',_bytes(1,sharing),sid);created=True
        for path,fid,size in items:
            with tempfile.TemporaryFile() as encrypted, path.open('rb') as source:
                encrypt_attachment(source,encrypted,key,fid)
                if source.tell()!=size or os.fstat(source.fileno()).st_size!=size:
                    raise IOError('file changed during transfer')
                encrypted_size=encrypted.tell();encrypted.seek(0)
                location=upload_file(token,encrypted,encrypted_size)
            descriptor=_bytes(1,fid)+_bytes(2,location)+_number(3,encrypted_size)
            client.call_raw('UpdateSharingUploads',_bytes(1,descriptor)+_bytes(2,sid),sid)
        return link_for_key(key)
    except BaseException:
        if created:
            try:client.call_raw('CancelSharing',_bytes(1,sid),sid)
            except Exception:pass
        raise
    finally:client.close()


def receive_files(token, link, directory, *, timeout=60, poll_interval=2):
    if timeout < 0 or poll_interval <= 0:
        raise ValueError('invalid cloud receive timeout or poll interval')
    key=key_from_link(link);sid=sharing_id(key);client=CloudClient(token)
    deadline=time.monotonic()+timeout
    try:
        receiver_id=str(uuid.uuid4())
        receiver_metadata=_encrypt_bytes(_bytes(1,'OpenQuickShare'),key,sid,'receiverMetadataEncryption')
        receiver=_bytes(1,receiver_id)+_bytes(5,receiver_metadata)
        registered=_fields(client.call_raw('RegisterReceiver',_bytes(1,sid)+_bytes(3,receiver),sid))
        messages=registered.get(4,[])
        while True:
            if not messages:
                try:
                    response=client.find_sharing(sid,receiver_id)
                    messages=_fields(response).get(1,[])
                except grpc.RpcError as exc:
                    if exc.code() not in (grpc.StatusCode.UNAVAILABLE, grpc.StatusCode.DEADLINE_EXCEEDED):
                        raise
            if len(messages)>1:raise ValueError('invalid sharing response')
            attachments=_fields(messages[0]).get(2,[]) if messages else []
            if attachments and all(_fields(item).get(7) for item in attachments):break
            remaining=deadline-time.monotonic()
            if remaining<=0:raise TimeoutError('cloud sharing files were not ready before the timeout')
            time.sleep(min(poll_interval,remaining))
            messages=[]
    finally:client.close()
    directory=Path(directory);directory.mkdir(parents=True,exist_ok=True);items=[];names=set()
    for raw in attachments:
        item=_fields(raw)
        try:
            fid=item[1][0].decode('utf-8');url=item[7][0].decode('utf-8');encrypted_metadata=item[8][0]
            size=item[3][0]
        except (KeyError,IndexError,UnicodeError) as exc:raise ValueError('attachment is not ready') from exc
        wrapper=_fields(_decrypt_bytes(encrypted_metadata,key,fid,'fileMetadataEncryption'))
        try:
            info=_fields(wrapper[1][0])
            name=info[1][0].decode('utf-8')
        except (KeyError,IndexError,UnicodeError) as exc:raise ValueError('invalid filename') from exc
        if name in ('','.','..') or Path(name).name!=name:raise ValueError('unsafe filename')
        if name in names:raise ValueError('duplicate filename in sharing')
        names.add(name)
        target=directory/name
        if target.exists():raise FileExistsError(target)
        parsed=urlsplit(url)
        if parsed.scheme!='https' or parsed.hostname!=DOWNLOAD_HOST or parsed.username or parsed.password:
            raise ValueError('untrusted download URL')
        items.append((fid,url,size,target))
    opener=urllib.request.build_opener(_NoRedirect(),urllib.request.HTTPSHandler(
        context=ssl.create_default_context(cafile=certifi.where())))
    staged=[];received=[]
    try:
        for fid,url,size,target in items:
            request=urllib.request.Request(url)
            with opener.open(request,timeout=60) as response:
                with tempfile.TemporaryFile() as ciphertext:
                    while chunk:=response.read(1024*1024):ciphertext.write(chunk)
                    ciphertext.seek(0)
                    with tempfile.NamedTemporaryFile(dir=directory,prefix='.openquickshare-',delete=False) as output:
                        temporary=Path(output.name)
                        staged.append((temporary,target))
                        decrypt_attachment(ciphertext,output,key,fid)
            if temporary.stat().st_size!=size:raise ValueError('received size does not match metadata')
        for temporary,target in staged:
            os.link(temporary,target)
            received.append(target)
    except BaseException:
        for temporary,target in staged:
            if target in received:
                try:
                    if os.path.samestat(temporary.stat(),target.stat()):target.unlink()
                except FileNotFoundError:pass
        raise
    finally:
        for temporary,_ in staged:temporary.unlink(missing_ok=True)
    return received
