///|
async fn main {
  let peers = @bluez.scan_ble(6000)
  if peers.is_empty() {
    println("No Quick Share BLE advertisements found.")
    return
  }
  println("Found \{peers[0].address}; connecting to GATT.")
  let gatt = @bluez.Gatt::connect(peers[0])
  println("GATT subscribed; negotiating Weave.")
  try {
    let stream = @bluez.BleStream::open(gatt)
    println("Quick Share BLE Weave handshake completed.")
    stream.close()
  } catch {
    @bluez.BusError(e) => {
      println("BLE error: \{e}")
      gatt.close()
    }
    err => raise err
  }
}
