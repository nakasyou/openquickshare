"""Send files to a nearby device that scanned this session's QR code."""
from __future__ import annotations

import asyncio
import time
from pathlib import Path

import qrcode
from bleak import BleakScanner

from .discovery import Advertisement, SERVICE_UUID, endpoint_info, is_quickshare_advertisement
from .qr_identity import QrIdentity
from .transfer import BleSender, Sender
from .lan import scan as scan_lan


async def send_qr(paths, *, timeout=120):
    paths=[Path(path).resolve(strict=True) for path in paths]
    if not paths or any(not path.is_file() for path in paths):
        raise ValueError('expected one or more regular files')
    if len({path.name for path in paths})!=len(paths):
        raise ValueError('file names must be unique')
    if timeout<=0:
        raise ValueError('timeout must be positive')
    identity=QrIdentity.generate()
    qr=qrcode.QRCode(border=2)
    qr.add_data(identity.link);qr.make(fit=True)
    qr.print_ascii(invert=True)
    print('Scan this QR code with the receiving Android device.',flush=True)
    print('Private link: '+identity.link,flush=True)
    deadline=time.monotonic()+timeout
    attempted={}
    while (remaining:=deadline-time.monotonic())>0:
        # QR receivers normally advertise on the LAN as well as BLE. LAN
        # avoids exhausting Android's short QR timeout during GATT setup.
        for peer in await scan_lan(min(1.0,remaining)):
            if not identity.matches_advertisement(peer.endpoint_info):continue
            key=('lan',peer.endpoint_id,peer.addresses,peer.port)
            if time.monotonic()-attempted.get(key,0)<5:continue
            attempted[key]=time.monotonic()
            sender=Sender(peer);verified=False
            try:
                await asyncio.wait_for(sender.connect(),3)
                await sender.negotiate(qr_identity=identity)
                verified=True
                await sender.send_files(paths)
                return
            except (OSError,ConnectionError,ValueError,TimeoutError,asyncio.IncompleteReadError) as exc:
                if verified:raise
                print(f'Nearby LAN device did not complete QR authentication: {exc}',flush=True)
            finally:
                await sender.close()
        remaining=deadline-time.monotonic()
        if remaining<=0:break
        queue=asyncio.Queue()
        def discovered(device,advertisement):
            data=advertisement.service_data.get(SERVICE_UUID,b'')
            if (is_quickshare_advertisement(data)
                and identity.matches_advertisement(endpoint_info(data))
                and time.monotonic()-attempted.get(device.address,0)>=5):
                queue.put_nowait(Advertisement(device.address,advertisement.rssi,data,device))
        async with BleakScanner(detection_callback=discovered):
            try:advertisement=await asyncio.wait_for(queue.get(),min(2.0,remaining))
            except TimeoutError:continue
            # Full advertisements carry more endpoint information; prefer them
            # when the same scan also sees short background advertisements.
            await asyncio.sleep(min(0.3,max(0,deadline-time.monotonic())))
            while not queue.empty():
                candidate=queue.get_nowait()
                if len(candidate.data)>len(advertisement.data):advertisement=candidate
        attempted[advertisement.address]=time.monotonic()
        sender=BleSender(advertisement.address,advertisement,connect_timeout=5)
        verified=False
        try:
            await sender.connect()
            await sender.negotiate(qr_identity=identity)
            verified=True
            await sender.send_files(paths)
            return
        except (ConnectionError,ValueError,TimeoutError,asyncio.IncompleteReadError) as exc:
            if verified:raise
            print(f'Nearby device did not complete QR authentication: {exc}',flush=True)
        finally:
            await sender.close()
    raise TimeoutError('no receiver authenticated the QR code before the timeout')
