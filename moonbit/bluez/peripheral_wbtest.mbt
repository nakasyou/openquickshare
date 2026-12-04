///|
async test "BLE peer disconnect wakes a blocked packet reader" {
  let packets = PeerPackets::new()
  defer packets.queue.close()
  packets.stopped()
  packets.push(b"packet", 512)
  packets.stopped()
  assert_eq(packets.read(), (b"packet", 512))
  let disconnected = try {
    ignore(packets.read())
    false
  } catch {
    BusError("BLE peer disconnected") => true
    _ => false
  }
  assert_true(disconnected)
}
