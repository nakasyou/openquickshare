///|
/// Nearby BLE stream using BlueZ GATT and Weave framing.
pub struct BleStream {
  gatt : Gatt
  weave : @core.Weave
  write_lock : @async.Mutex
}

///|
/// Negotiate Weave and announce the Nearby service over an established GATT link.
pub async fn BleStream::open(gatt : Gatt) -> BleStream {
  let requested = gatt.max_packet_size()
  println(
    "[BLE transport] ATT MTU supports up to \{requested} bytes per packet; negotiating Weave",
  )
  let handshake = b"\x80\x00\x01\x00\x01" +
    Bytes::from_array([(requested >> 8).to_byte(), (requested & 255).to_byte()])
  gatt.write(handshake)
  let response = @async.with_timeout(15000, () => gatt.read())
  if response.length() < 5 || response[0] != b'\x81' {
    raise BusError("invalid Weave confirmation")
  }
  let version = response[1].to_int() * 256 + response[2].to_int()
  let packet_size = response[3].to_int() * 256 + response[4].to_int()
  if version != 1 || packet_size < 20 || packet_size > 512 {
    raise BusError("unsupported Weave version or packet size")
  }
  let negotiated = packet_size.min(requested)
  println(
    "[BLE transport] Weave packet size: \{negotiated} bytes (peer advertised \{packet_size})",
  )
  let weave = match @core.Weave::new(negotiated) {
    Ok(v) => v
    Err(e) => raise BusError(e)
  }
  let stream : BleStream = { gatt, weave, write_lock: @async.Mutex(), }
  stream.write_message(@core.ble_socket_introduction())
  stream
}

///|
async fn BleStream::write_message(self : BleStream, message : Bytes) -> Unit {
  self.write_lock.acquire()
  defer self.write_lock.release()
  let packets = match self.weave.fragment(message) {
    Ok(v) => v
    Err(e) => raise BusError(e)
  }
  for packet in packets {
    self.gatt.write(packet)
  }
}

///|
async fn BleStream::read_message(self : BleStream) -> Bytes {
  for ;; {
    let packet = self.gatt.read()
    if packet.length() >= 1 && (packet[0].to_int() & 0x8f) == 0x82 {
      raise BusError("peer reported a Weave protocol error")
    }
    match self.weave.consume(packet) {
      Ok(Some(message)) => return message
      Ok(None) => ()
      Err(e) =>
        raise BusError(
          "\{e} (received \{packet.length()} bytes, first=\{if packet.length() > 0 { packet[0].to_int() } else { -1 }})",
        )
    }
  }
  abort("unreachable")
}

///|
/// Send one length-prefixed Nearby frame through BLE.
pub async fn BleStream::write_frame(self : BleStream, frame : Bytes) -> Unit {
  let message = match @core.ble_socket_frame(frame) {
    Ok(v) => v
    Err(e) => raise BusError(e)
  }
  self.write_message(message)
}

///|
/// Receive a Nearby frame, handling control packets and sending acknowledgements.
pub async fn BleStream::read_frame(self : BleStream) -> Bytes {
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
pub async fn BleStream::close(self : BleStream) -> Unit {
  self.gatt.close()
}

///|
pub impl @lan.FrameStream for BleStream with fn recv_frame(self) {
  self.read_frame()
}

///|
pub impl @lan.FrameStream for BleStream with fn send_frame(self, data) {
  self.write_frame(data)
}

///|
pub extend BleStream with @lan.FrameStream::{recv_frame, send_frame}

///|
pub impl @lan.FrameStream for BleStream with fn recv_secure(self, channel) {
  @lan.read_secure_direct(self, channel)
}

///|
pub impl @lan.FrameStream for BleStream with fn send_secure(self, channel, data) {
  @lan.write_secure_direct(self, channel, data)
}
