///|
/// Nearby BLE responder stream over a registered GATT peripheral.
pub struct PeripheralStream {
  peripheral : Peripheral
  weave : @core.Weave
  write_lock : @async.Mutex
}

///|
/// Accept the Weave handshake and validate the Nearby service introduction.
pub async fn PeripheralStream::accept(
  peripheral : Peripheral,
) -> PeripheralStream {
  let t_hs = @env.now()
  println("[BLE] Waiting for Weave handshake packet...")
  let (handshake, mtu) = peripheral.packets.read()
  println(
    "[BLE] Received Weave handshake (\{handshake.length()} bytes, \{@env.now() - t_hs}ms)",
  )
  if handshake.length() < 7 || handshake[0] != b'\x80' {
    raise BusError("invalid Weave handshake")
  }
  let min_version = handshake[1].to_int() * 256 + handshake[2].to_int()
  let max_version = handshake[3].to_int() * 256 + handshake[4].to_int()
  let requested_size = handshake[5].to_int() * 256 + handshake[6].to_int()
  if min_version > 1 ||
    max_version < 1 ||
    (requested_size != 0 && requested_size < 20) {
    raise BusError("unsupported Weave parameters")
  }
  let att_payload_size = (mtu - 3).max(20).min(512)
  let packet_size = if requested_size > 0 {
    requested_size.min(att_payload_size)
  } else {
    att_payload_size
  }
  println(
    "[BLE] Sending Weave handshake response (requested_size=\{requested_size}, mtu=\{mtu}, using=\{packet_size})...",
  )
  let t_wr = @env.now()
  peripheral.write(
    b"\x81\x00\x01" +
    Bytes::from_array([
      (packet_size >> 8).to_byte(),
      (packet_size & 255).to_byte(),
    ]),
  )
  println("[BLE] Sent Weave handshake response (\{@env.now() - t_wr}ms)")
  let weave = match @core.Weave::new(packet_size) {
    Ok(v) => v
    Err(e) => raise BusError(e)
  }
  let stream : PeripheralStream = {
    peripheral,
    weave,
    write_lock: @async.Mutex(),
  }
  let t_intro = @env.now()
  println("[BLE] Waiting for BLE service introduction message...")
  let introduction = @async.with_timeout(30000, () => stream.read_message())
  println(
    "[BLE] Received BLE service introduction (\{introduction.length()} bytes, \{@env.now() - t_intro}ms)",
  )
  if !@core.validate_ble_introduction(introduction) {
    raise BusError("invalid BLE service introduction")
  }
  stream
}

///|
async fn PeripheralStream::write_message(
  self : PeripheralStream,
  message : Bytes,
) -> Unit {
  self.write_lock.acquire()
  defer self.write_lock.release()
  let packets = match self.weave.fragment(message) {
    Ok(v) => v
    Err(e) => raise BusError(e)
  }
  for packet in packets {
    self.peripheral.write(packet)
  }
}

///|
async fn PeripheralStream::read_message(self : PeripheralStream) -> Bytes {
  for ;; {
    let packet = self.peripheral.read()
    match self.weave.consume(packet) {
      Ok(Some(message)) => return message
      Ok(None) => ()
      Err(e) => raise BusError(e)
    }
  }
  abort("unreachable")
}

///|
pub impl @lan.FrameStream for PeripheralStream with fn recv_frame(self) {
  for ;; {
    let message = self.read_message()
    if message.length() >= 3 &&
      message[0] == b'\x00' &&
      message[1] == b'\x00' &&
      message[2] == b'\x00' {
      let kind = match @core.ble_socket_control_type(message) {
        Ok(v) => v
        Err(e) => raise BusError(e)
      }
      if kind == 2 {
        raise BusError("BLE peer disconnected")
      }
      continue
    }
    let frame = match @core.parse_ble_socket_frame(message) {
      Ok(v) => v
      Err(e) => raise BusError(e)
    }
    let ack = match @core.ble_socket_ack(frame.length()) {
      Ok(v) => v
      Err(e) => raise BusError(e)
    }
    self.write_message(ack)
    return frame
  }
  abort("unreachable")
}

///|
pub impl @lan.FrameStream for PeripheralStream with fn send_frame(self, frame) {
  let message = match @core.ble_socket_frame(frame) {
    Ok(v) => v
    Err(e) => raise BusError(e)
  }
  self.write_message(message)
}

///|
pub extend PeripheralStream with @lan.FrameStream::{recv_frame, send_frame}

///|
pub impl @lan.FrameStream for PeripheralStream with fn recv_secure(
  self,
  channel,
) {
  @lan.read_secure_direct(self, channel)
}

///|
pub impl @lan.FrameStream for PeripheralStream with fn send_secure(
  self,
  channel,
  data,
) {
  @lan.write_secure_direct(self, channel, data)
}
