from __future__ import annotations
import argparse
import getpass
import sys
from .oauth import authorize, NEARBY_SCOPES

def main() -> int:
    parser = argparse.ArgumentParser(description='Quick Share investigation tools')
    parser.add_argument('command', choices=['auth', 'account-info', 'certificates', 'register', 'logout', 'scan', 'lan-scan', 'send', 'receive', 'qr-send', 'cloud-send', 'cloud-receive'])
    parser.add_argument('file', nargs='*', help='files to send or receive directory')
    parser.add_argument('--advertise-ip', help='explicit IPv4 address for the receive advertisement')
    parser.add_argument('--port', type=int, default=9301, help='LAN receive port (default: 9301; 0: automatic)')
    parser.add_argument('--output', default='downloads', help='cloud receive directory')
    parser.add_argument('--once', action='store_true', help='stop after one LAN transfer')
    parser.add_argument('--ble', action='store_true', help='receive over BLE rather than LAN')
    parser.add_argument('--ble-address', help='BLE address returned by scan')
    parser.add_argument('--endpoint', help='four-character LAN endpoint ID')
    parser.add_argument('--client-id', help='your own OAuth client ID')
    parser.add_argument('--timeout', type=float, help='scan or cloud upload wait in seconds (default: 10 for scans, 60 for cloud receive)')
    parser.add_argument('--client-secret', action='store_true', help='prompt for an OAuth client secret')
    parser.add_argument('--windows-client', action='store_true', help='use the desktop client embedded in the downloaded Windows executable')
    args = parser.parse_args()
    if args.timeout is None:
        args.timeout=120 if args.command=='qr-send' else 60 if args.command=='cloud-receive' else 10
    if args.command == 'qr-send':
        if not args.file:parser.error('qr-send requires one or more files')
        import asyncio
        from .qr_send import send_qr
        try:
            from .private_identity import refresh_identity_if_needed
            refresh_identity_if_needed()
            asyncio.run(send_qr(args.file,timeout=args.timeout))
        except KeyboardInterrupt:return 130
        except Exception as exc:
            print(f'QR transfer failed: {exc}',file=sys.stderr)
            return 1
        return 0
    if args.command in ('cloud-send','cloud-receive'):
        if not args.file or (args.command=='cloud-receive' and len(args.file)!=1):
            parser.error('cloud-send requires files; cloud-receive requires one Quick Share link')
        try:
            from .windows_credentials import read_client
            from .credentials import load_refresh_token, refresh_access_token
            from .cloud_transfer import send_files, receive_files
            client_id,client_secret=read_client()
            refresh=load_refresh_token(client_id)
            if not refresh:raise ValueError('run auth first')
            token=refresh_access_token(client_id,client_secret,refresh)['access_token']
            if args.command=='cloud-send':
                link=send_files(token,args.file)
                print('Share this private link with the recipient:',flush=True)
                print(link,flush=True)
            else:
                link=sys.stdin.readline().strip() if args.file[0]=='-' else args.file[0]
                for path in receive_files(token,link,args.output,timeout=args.timeout):print(f'Received: {path}',flush=True)
        except Exception as exc:
            print(f'Cloud transfer failed: {exc}',file=sys.stderr)
            return 1
        return 0
    if args.command == 'receive':
        if len(args.file)>1: parser.error('receive accepts at most one directory')
        import asyncio
        from pathlib import Path
        if args.ble:
            from .ble_receive import serve_ble
            operation=serve_ble(Path(args.file[0] if args.file else 'downloads'))
        else:
            from .receive import serve
            operation=serve(Path(args.file[0] if args.file else 'downloads'), advertise_ip=args.advertise_ip, port=args.port, once=args.once)
        try:
            from .private_identity import refresh_identity_if_needed
            refresh_identity_if_needed()
            asyncio.run(operation)
        except KeyboardInterrupt: return 130
        except Exception as exc:
            print(f'Receive failed: {exc}', file=sys.stderr)
            return 1
        return 0
    if args.command == 'send':
        if not args.file or bool(args.endpoint) == bool(args.ble_address):
            parser.error('send requires a file and exactly one of --endpoint or --ble-address')
        import asyncio
        from pathlib import Path
        from .lan import scan
        from .transfer import Sender, BleSender
        async def run_send():
            if args.ble_address:
                sender = BleSender(args.ble_address)
            else:
                peers = await scan(args.timeout)
                matches = [peer for peer in peers if peer.endpoint_id == args.endpoint]
                if len(matches) != 1:
                    raise ValueError('endpoint not found or ambiguous')
                sender = Sender(matches[0])
            try:
                await sender.connect()
                await sender.negotiate()
                await sender.send_files([Path(path) for path in args.file])
            finally:
                await sender.close()
        try:
            from .private_identity import refresh_identity_if_needed
            refresh_identity_if_needed()
            asyncio.run(run_send())
        except Exception as exc:
            print(f'Transfer failed: {exc}', file=sys.stderr)
            return 1
        return 0
    if args.command == 'lan-scan':
        import asyncio
        from .lan import scan
        for peer in asyncio.run(scan(args.timeout)):
            print(f'{peer.endpoint_id} {peer.name} {peer.addresses}:{peer.port}')
        return 0
    if args.command == 'scan':
        import asyncio
        from .discovery import scan
        for device in asyncio.run(scan(args.timeout)):
            print(f'{device.address} RSSI={device.rssi} data={device.data.hex()}')
        return 0
    if args.windows_client and (args.client_id or args.client_secret):
        parser.error('--windows-client cannot be combined with --client-id or --client-secret')
    if not args.client_id and not args.client_secret:
        args.windows_client = True
    if args.windows_client:
        from .windows_credentials import read_client
        try:
            client_id, client_secret = read_client()
        except (OSError, ValueError) as exc:
            print(f'Cannot read Windows client: {exc}', file=sys.stderr)
            return 1
    else:
        if not args.client_id:
            parser.error('--client-id or --windows-client is required for authentication')
        client_id = args.client_id
        client_secret = getpass.getpass('Client secret: ') if args.client_secret else ''
    if args.command == 'logout':
        if not args.windows_client:
            parser.error('logout currently supports the Windows client only')
        from .credentials import SERVICE as TOKEN_SERVICE
        from .certificates import SERVICE as CERT_SERVICE
        from .private_identity import SERVICE as IDENTITY_SERVICE
        import keyring
        try:
            for service in (TOKEN_SERVICE, CERT_SERVICE, IDENTITY_SERVICE):
                if keyring.get_password(service, client_id) is not None:
                    keyring.delete_password(service, client_id)
            if keyring.get_password(IDENTITY_SERVICE,client_id+':pending') is not None:
                keyring.delete_password(IDENTITY_SERVICE,client_id+':pending')
        except keyring.errors.KeyringError as exc:
            print(f'Could not remove local credentials: {exc}', file=sys.stderr)
            return 1
        print('Removed local credentials and certificate cache. Google authorization was not revoked.')
        return 0
    try:
        if args.windows_client:
            from .credentials import load_refresh_token, save_refresh_token, refresh_access_token
            refresh_token = load_refresh_token(client_id)
            if args.command in ('account-info', 'certificates', 'register') and refresh_token:
                token = refresh_access_token(client_id, client_secret, refresh_token)
            else:
                token = authorize(client_id, client_secret, scopes=NEARBY_SCOPES[:1])
                if token.get('refresh_token'):
                    save_refresh_token(client_id, token['refresh_token'])
                    print('Refresh token saved in the desktop keyring.', flush=True)
                elif not refresh_token:
                    raise ValueError('Google did not return a refresh token; run auth again and grant access')
        else:
            token = authorize(client_id, client_secret, scopes=NEARBY_SCOPES)
    except Exception as exc:
        print(f'Authorization failed: {exc}', file=sys.stderr)
        return 1
    if args.command in ('account-info', 'certificates', 'register'):
        from .identity import IdentityClient
        client = IdentityClient(token['access_token'])
        try:
            if args.command == 'account-info':
                result = client.account_info()
                print(result)
            elif args.command == 'certificates':
                from .certificates import sync_certificates
                total = sync_certificates(client, client_id)
                print(f'Synchronized {total} public certificates to the desktop keyring.')
            else:
                from .private_identity import register_identity
                register_identity(client, client_id)
                print('Published self-share device credentials.')
        except Exception as exc:
            print(f'Nearby identity request failed: {exc}', file=sys.stderr)
            return 1
        finally:
            client.close()
    else:
        print('Google authorization completed.')
        if args.windows_client:
            from .identity import IdentityClient
            from .certificates import sync_certificates
            client = IdentityClient(token['access_token'])
            try:
                count = sync_certificates(client, client_id)
                print(f'Synchronized {count} public certificates to the desktop keyring.')
            except Exception as exc:
                print(f'Certificate synchronization failed: {exc}', file=sys.stderr)
                return 1
            finally:
                client.close()
    del token
    return 0

if __name__ == '__main__':
    raise SystemExit(main())
