///|
pub suberror TransportError {
  TransportError(String)
}

///|
/// Maximum incoming and outgoing Nearby frame length.
pub let max_frame_size : Int32 = 4 * 1024 * 1024

///|
/// Read one 32-bit big-endian length-prefixed Nearby frame.
async fn tcp_read_frame(conn : @socket.Tcp) -> Bytes {
  let header = conn.read_exactly(4)
  let size = (header[0].to_uint() << 24) |
    (header[1].to_uint() << 16) |
    (header[2].to_uint() << 8) |
    header[3].to_uint()
  if size == 0U || size > max_frame_size.reinterpret_as_uint() {
    raise TransportError("frame exceeds size limit")
  }
  conn.read_exactly(size.reinterpret_as_int())
}

///|
/// Write one 32-bit big-endian length-prefixed Nearby frame.
async fn tcp_write_frame(conn : @socket.Tcp, data : Bytes) -> Unit {
  let size = data.length()
  if size == 0 || size > max_frame_size {
    raise TransportError("frame exceeds size limit")
  }
  let header = Bytes::from_array([
    (size >> 24).to_byte(),
    (size >> 16).to_byte(),
    (size >> 8).to_byte(),
    size.to_byte(),
  ])
  conn.write(header)
  conn.write(data)
}

///|
/// Send an authenticated and sequenced device message with a fresh OS-random IV.
pub async fn write_secure(
  conn : &FrameStream,
  channel : @core.DeviceChannel,
  data : Bytes,
) -> Unit {
  conn.send_secure(channel, data)
}

///|
/// Default secure write for transports without an upgrade manager.
pub async fn write_secure_direct(
  conn : &FrameStream,
  channel : @core.DeviceChannel,
  data : Bytes,
) -> Unit {
  let iv = @seed.bytes(16, @random.source) catch {
    _ => raise TransportError("secure random generation failed")
  }
  let encoded = match channel.encode(data, iv) {
    Ok(v) => v
    Err(e) => raise TransportError(e)
  }
  write_frame(conn, encoded)
}

///|
pub async fn read_secure(
  conn : &FrameStream,
  channel : @core.DeviceChannel,
) -> Bytes {
  conn.recv_secure(channel)
}

///|
/// Default secure read for transports without an upgrade manager.
pub async fn read_secure_direct(
  conn : &FrameStream,
  channel : @core.DeviceChannel,
) -> Bytes {
  let encoded = read_frame(conn)
  match channel.decode(encoded) {
    Ok(v) => v
    Err(e) => raise TransportError(e)
  }
}

///|
/// A transport for complete Nearby frames, implemented by TCP and BLE.
pub(open) trait FrameStream {
  async fn recv_frame(Self) -> Bytes
  async fn send_frame(Self, Bytes) -> Unit
  async fn recv_secure(Self, @core.DeviceChannel) -> Bytes
  async fn send_secure(Self, @core.DeviceChannel, Bytes) -> Unit
}

///|
pub impl FrameStream for @socket.Tcp with fn recv_frame(self) {
  tcp_read_frame(self)
}

///|
pub impl FrameStream for @socket.Tcp with fn send_frame(self, data) {
  tcp_write_frame(self, data)
}

///|
pub impl FrameStream for @socket.Tcp with fn recv_secure(self, channel) {
  read_secure_direct(self, channel)
}

///|
pub impl FrameStream for @socket.Tcp with fn send_secure(self, channel, data) {
  write_secure_direct(self, channel, data)
}

///|
pub async fn read_frame(conn : &FrameStream) -> Bytes {
  conn.recv_frame()
}

///|
pub async fn write_frame(conn : &FrameStream, data : Bytes) -> Unit {
  conn.send_frame(data)
}
