"""BLE advertisements observed from a Pixel's Quick Share receive screen.

The three-byte marker and service UUID were identified from observations of the
connected device; this only recognizes this advertisement form.
"""
from __future__ import annotations
from dataclasses import dataclass, field
from bleak import BleakScanner

SERVICE_UUID = '0000fef3-0000-1000-8000-00805f9b34fb'
OBSERVED_MARKER = bytes.fromhex('fc9f5e')

@dataclass(frozen=True)
class Advertisement:
    address: str
    rssi: int
    data: bytes
    device: object = field(default=None, compare=False, repr=False)


def is_quickshare_advertisement(data: bytes) -> bool:
    return len(data) >= 4 and (data[1:4] == OBSERVED_MARKER or (data[0] == 0x4a and data[2] == 0x23))


def endpoint_info(data: bytes) -> bytes:
    """Extract Nearby Sharing endpoint info from regular or fast BLE data."""
    if len(data) >= 17 and data[:4] == b'\x48' + OBSERVED_MARKER:
        size = int.from_bytes(data[4:8], 'big')
        payload = data[8:8 + size]
        if len(payload) < 9 or payload[1:4] != OBSERVED_MARKER:
            return b''
        length = payload[8]
        return payload[9:9 + length] if len(payload) >= 9 + length else b''
    if len(data) >= 8 and data[0] == 0x4a and data[2] == 0x23:
        length = data[7]
        return data[8:8 + length] if len(data) >= 8 + length else b''
    return b''


async def scan(timeout: float = 10.0) -> list[Advertisement]:
    if timeout <= 0:
        raise ValueError('timeout must be positive')
    devices = await BleakScanner.discover(timeout=timeout, return_adv=True)
    result = []
    for _, (device, adv) in devices.items():
        data = adv.service_data.get(SERVICE_UUID)
        if data and is_quickshare_advertisement(data):
            result.append(Advertisement(device.address, adv.rssi, data, device))
    return result
