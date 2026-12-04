"""LAN discovery for the Quick Share service observed from the test device."""
from __future__ import annotations
import asyncio
import base64
from dataclasses import dataclass
from zeroconf import ServiceStateChange
from zeroconf.asyncio import AsyncServiceBrowser, AsyncServiceInfo, AsyncZeroconf

SERVICE_TYPE = '_FC9F5ED42C8A._tcp.local.'

@dataclass(frozen=True)
class LanPeer:
    endpoint_id: str
    name: str
    addresses: tuple[str, ...]
    port: int
    endpoint_info: bytes


def _unbase64(value: str) -> bytes:
    return base64.urlsafe_b64decode(value + '=' * (-len(value) % 4))


def parse_peer(instance: str, info: AsyncServiceInfo) -> LanPeer:
    label = instance.split('.', 1)[0]
    raw = _unbase64(label)
    if len(raw) < 10 or raw[5:8] != bytes.fromhex('fc9f5e'):
        raise ValueError('unexpected service name')
    endpoint = raw[1:5].decode('ascii')
    advertised = info.properties.get(b'n', b'')
    endpoint_info = _unbase64(advertised.decode('ascii'))
    name = ''
    if len(endpoint_info) > 18:
        size = endpoint_info[17]
        if len(endpoint_info) >= 18 + size:
            name = endpoint_info[18:18 + size].decode('utf-8', errors='replace')
    return LanPeer(endpoint, name, tuple(info.parsed_addresses()), info.port, endpoint_info)


async def scan(timeout: float = 5) -> list[LanPeer]:
    if timeout <= 0:
        raise ValueError('timeout must be positive')
    names: set[str] = set()
    async with AsyncZeroconf() as zc:
        def changed(zeroconf, service_type, name, state_change):
            if state_change is not ServiceStateChange.Removed:
                names.add(name)
        browser = AsyncServiceBrowser(zc.zeroconf, SERVICE_TYPE, handlers=[changed])
        try:
            await asyncio.sleep(timeout)
            result = []
            for name in sorted(names):
                info = AsyncServiceInfo(SERVICE_TYPE, name)
                if await info.async_request(zc.zeroconf, 1500):
                    try: result.append(parse_peer(name, info))
                    except (ValueError, UnicodeError): pass
            return result
        finally:
            await browser.async_cancel()
