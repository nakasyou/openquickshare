"""Extract serialized protobuf file descriptors from a Windows Quick Share binary."""
import argparse
from pathlib import Path
from google.protobuf import descriptor_pb2, json_format

NAMES = ('third_party/nearby/sharing/proto/wire_format.proto',
         'third_party/nearby/connections/implementation/proto/offline_wire_formats.proto',
         'third_party/nearby/internal/auth/oauth_config.proto',
         'third_party/nearby/internal/auth/credential_data.proto',
         'java/com/google/security/cryptauth/lib/securemessage/securemessage.proto',
         'third_party/ukey2/src/main/proto/ukey.proto',
         'third_party/ukey2/src/main/proto/device_to_device_messages.proto',
         'third_party/ukey2/src/main/proto/securegcm.proto',
         'third_party/nearby/proto/mediums/ble_frames.proto',
         'third_party/nearby/proto/sharing_enums.proto',
         'google/nearby/identity/v1/rpcs.proto',
         'google/nearby/identity/v1/resources.proto',
         'google/nearby/identity/v1/binding.proto')
# Valid FileDescriptorProto fields and wire types.
TYPES = {1: 2, 2: 2, 3: 2, 4: 2, 5: 2, 6: 2, 7: 2, 8: 2, 9: 2, 10: 0, 11: 0, 12: 2, 14: 0}

def varint(data, pos):
    value = 0
    for shift in range(0, 70, 7):
        if pos >= len(data): raise ValueError('truncated varint')
        b = data[pos]; pos += 1; value |= (b & 127) << shift
        if not b & 128: return value, pos
    raise ValueError('invalid varint')

def extract(data, name):
    encoded = name.encode()
    marker = bytes([10, len(encoded)]) + encoded
    start = data.find(marker)
    if start < 0: raise ValueError(f'descriptor not found: {name}')
    pos = start
    while pos < len(data):
        try:
            tag, after = varint(data, pos)
            field, wire = tag >> 3, tag & 7
            if TYPES.get(field) != wire: break
            if wire == 2:
                length, after = varint(data, after)
                end = after + length
            else:
                _, end = varint(data, after)
            if end > len(data): break
            pos = end
        except ValueError:
            break
    raw = data[start:pos]
    descriptor = descriptor_pb2.FileDescriptorProto.FromString(raw)
    if descriptor.name != name or not descriptor.package:
        raise ValueError(f'invalid descriptor: {name}')
    return raw, descriptor

def main():
    p = argparse.ArgumentParser()
    p.add_argument('exe', type=Path)
    p.add_argument('output', type=Path)
    args = p.parse_args()
    args.output.mkdir(parents=True, exist_ok=True)
    binary = args.exe.read_bytes()
    for name in NAMES:
        raw, desc = extract(binary, name)
        base = args.output / Path(name).name
        base.with_suffix('.descriptor.pb').write_bytes(raw)
        base.with_suffix('.descriptor.json').write_text(json_format.MessageToJson(desc), encoding='utf-8')
        print(f'{name}: {len(raw)} bytes, {len(desc.message_type)} messages')

if __name__ == '__main__': main()
