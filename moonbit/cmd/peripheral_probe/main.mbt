///|
async fn main {
  run() catch {
    @bluez.BusError(message) => fail("peripheral: \{message}")
    err => raise err
  }
}

///|
async fn run() -> Unit {
  let endpoint = b"\x22" + Bytes::make(16, b'\x00') + b"\x0eOpenQuickShare"
  let ad = @core.ble_advertisement(b"TEST", endpoint, b"\x00\x00").unwrap()
  let peripheral = @bluez.Peripheral::start(ad)
  defer peripheral.close()
  println("BLE peripheral registered.")
  @async.with_timeout(15000, () => peripheral.serve())
}
