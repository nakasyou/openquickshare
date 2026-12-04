"""Cloud attachment streaming encryption primitives observed on Pixel.

The Pixel derives a 32-byte AES-GCM-HKDF-STREAMING key from an HKDF-SHA256
PRF using the UTF-8 label 'fileEncryption', and authenticates the file ID.
The server and QR-link operations live in cloud_transfer.
"""
from __future__ import annotations
import os
import base64
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from .key_derivation import hkdf_sha256

SEGMENT_SIZE=1024*1024
HEADER_SIZE=40
TAG_SIZE=16


def sharing_id(sharing_key: bytes) -> str:
    if len(sharing_key) not in (32,35): raise ValueError('expected a 32- or 35-byte sharing key')
    value=hkdf_sha256(sharing_key,b'',b'cloudSharingId',32)
    return base64.urlsafe_b64encode(value).rstrip(b'=').decode('ascii')


def encrypt_attachment(source, destination, sharing_key: bytes, file_id: str, *, label='fileEncryption', segment_size=SEGMENT_SIZE):
    if len(sharing_key) not in (32,35) or not file_id:
        raise ValueError('expected a valid sharing key and a nonempty file ID')
    if segment_size<HEADER_SIZE+TAG_SIZE+1: raise ValueError('segment size too small')
    key=hkdf_sha256(sharing_key,b'',label.encode('ascii'),32)
    salt=os.urandom(32);prefix=os.urandom(7)
    destination.write(bytes([HEADER_SIZE])+salt+prefix)
    aes=AESGCM(hkdf_sha256(key,salt,file_id.encode('utf-8'),32))
    capacity=segment_size-HEADER_SIZE-TAG_SIZE
    chunk=source.read(capacity)
    index=0
    while True:
        following=source.read(segment_size-TAG_SIZE)
        last=not following
        if index>=2**32:raise ValueError('attachment has too many segments')
        nonce=prefix+index.to_bytes(4,'big')+bytes([int(last)])
        destination.write(aes.encrypt(nonce,chunk,None))
        if last:break
        chunk=following;index+=1


def decrypt_attachment(source, destination, sharing_key: bytes, file_id: str, *, label='fileEncryption', segment_size=SEGMENT_SIZE):
    if len(sharing_key) not in (32,35) or not file_id:
        raise ValueError('expected a valid sharing key and a nonempty file ID')
    if segment_size<HEADER_SIZE+TAG_SIZE+1: raise ValueError('segment size too small')
    header=source.read(HEADER_SIZE)
    if len(header)!=HEADER_SIZE or header[0]!=HEADER_SIZE:
        raise ValueError('invalid streaming encryption header')
    salt=header[1:33];prefix=header[33:40]
    key=hkdf_sha256(sharing_key,b'',label.encode('ascii'),32)
    aes=AESGCM(hkdf_sha256(key,salt,file_id.encode('utf-8'),32))
    capacity=segment_size-HEADER_SIZE
    chunk=source.read(capacity)
    if len(chunk)<TAG_SIZE:raise ValueError('truncated encrypted attachment')
    index=0
    while True:
        following=source.read(segment_size)
        last=not following
        if index>=2**32:raise ValueError('attachment has too many segments')
        if not last and len(chunk)!=capacity:raise ValueError('truncated encrypted segment')
        nonce=prefix+index.to_bytes(4,'big')+bytes([int(last)])
        destination.write(aes.decrypt(nonce,chunk,None))
        if last:break
        chunk=following;capacity=segment_size;index+=1
