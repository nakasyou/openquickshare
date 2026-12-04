///|
/// Resolve only a unique LAN advertisement sharing the exact BLE certificate.
async fn main {
  let args = @argparse.Command("oqs-resolve-ble-lan", positionals=[
    PositionArg("windows_exe", num_args=@argparse.ValueRange::single()),
    PositionArg("address", num_args=@argparse.ValueRange::single()),
  ]).parse()
  guard args.values is { "windows_exe": [path], "address": [address], .. } else {
    fail("expected executable and BLE address")
  }
  let client = @gapi.configured_client(path)
  let trust = @gapi.load_trust(client)
  let peers = @bluez.scan_ble(4000, stop_when=peer => peer.address == address)
  let mut ble : @bluez.BlePeer? = None
  for peer in peers {
    if peer.address == address {
      ble = Some(peer)
      break
    }
  }
  guard ble is Some(peer) else { fail("BLE endpoint not found") }
  let now = @env.now() / 1000UL
  guard trust.advertised_same_account(peer.endpoint_info, now) else {
    fail("BLE endpoint ownership unknown")
  }
  let lans = @lan.scan_lan()
  let mut found : @lan.LanPeer? = None
  for item in lans {
    if trust.same_advertised_device(peer.endpoint_info, item.endpoint_info, now) {
      if found is Some(_) {
        fail("multiple matching LAN endpoints")
      }
      found = Some(item)
    }
  }
  guard found is Some(item) else { fail("no matching LAN endpoint") }
  println(item.endpoint)
}
