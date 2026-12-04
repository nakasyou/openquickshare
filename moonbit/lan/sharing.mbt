///|
priv struct PendingShare {
  id : UInt64
  total : UInt64
  data : Array[Byte]
}

///|
/// Send a serialized Sharing frame inside a pair of Connections payload packets.
pub async fn send_share(
  conn : &FrameStream,
  channel : @core.DeviceChannel,
  share : Bytes,
) -> Unit {
  if share.length() > max_frame_size - 1024 {
    raise TransportError("sharing frame too large")
  }
  let random = @seed.bytes(8, @random.source) catch {
    _ => raise TransportError("secure random generation failed")
  }
  let mut id = 0UL
  for byte in random {
    id = (id << 8) | byte.to_uint64()
  }
  id = id & 9223372036854775807UL
  let total = share.length().to_uint64()
  let chunk : @core.PayloadChunk = {
    id,
    kind: 1,
    total_size: total,
    offset: 0UL,
    index: 0UL,
    last: false,
    data: share,
  }
  let first = match @core.payload_frame(chunk) {
    Ok(v) => v
    Err(e) => raise TransportError(e)
  }
  write_secure(conn, channel, first)
  let end : @core.PayloadChunk = {
    id,
    kind: 1,
    total_size: total,
    offset: total,
    index: 1UL,
    last: true,
    data: b"",
  }
  let last = match @core.payload_frame(end) {
    Ok(v) => v
    Err(e) => raise TransportError(e)
  }
  write_secure(conn, channel, last)
}

///|
/// Receive one Sharing frame. Other frame types are ignored; keepalives are answered.
/// The memory and number of interleaved partial messages are bounded.
pub async fn receive_share(
  conn : &FrameStream,
  channel : @core.DeviceChannel,
) -> Bytes {
  let pending : Array[PendingShare] = []
  let mut buffered = 0
  while true {
    let t_rd = @env.now()
    let frame = @async.with_timeout(120000, () => read_secure(conn, channel))
    let (kind, _) = match @core.parse_offline_frame(frame) {
      Ok(v) => v
      Err(e) => raise TransportError(e)
    }
    if kind == 5 {
      println("[Sharing] Received keepalive (\{@env.now() - t_rd}ms)")
      match @core.keepalive_ack(frame) {
        Ok(Some(ack)) => write_secure(conn, channel, ack)
        Ok(None) => ()
        Err(e) => raise TransportError(e)
      }
    } else if kind == 3 {
      let packet_type = match @core.payload_packet_type(frame) {
        Ok(v) => v
        Err(e) => raise TransportError(e)
      }
      if packet_type == 1 {
        let chunk = match @core.parse_payload_frame(frame) {
          Ok(v) => v
          Err(e) => raise TransportError(e)
        }
        if chunk.kind == 1 {
          if chunk.total_size > max_frame_size.reinterpret_as_uint().to_uint64() {
            raise TransportError("sharing payload too large")
          }
          let mut index = -1
          for i = 0; i < pending.length(); i = i + 1 {
            if pending[i].id == chunk.id {
              index = i
            }
          }
          if index == -1 {
            if pending.length() >= 32 {
              raise TransportError("too many partial sharing payloads")
            }
            pending.push({ id: chunk.id, total: chunk.total_size, data: [], })
            index = pending.length() - 1
          }
          let item = pending[index]
          if item.total != chunk.total_size ||
            item.data.length().to_uint64() != chunk.offset {
            raise TransportError("invalid sharing payload offset or size")
          }
          if chunk.data.length() > max_frame_size - buffered {
            raise TransportError("sharing buffer limit exceeded")
          }
          for byte in chunk.data {
            item.data.push(byte)
          }
          buffered += chunk.data.length()
          if chunk.last {
            return Bytes::from_array(item.data)
          }
        }
      }
    }
  }
  abort("unreachable")
}

///|
fn describe_sharing_bytes(frame : Bytes) -> String {
  let hex = b"0123456789abcdef"
  let result = StringBuilder()
  for i = 0; i < frame.length() && i < 32; i = i + 1 {
    let byte = frame[i].to_int()
    result.write_char(hex[byte >> 4].to_int().unsafe_to_char())
    result.write_char(hex[byte & 15].to_int().unsafe_to_char())
  }
  if frame.length() > 32 {
    result.write_string("...")
  }
  "\{frame.length()} bytes, hex=\{result.to_string()}"
}

///|
/// Wait for an introduction after verification, ignoring progress and repeated success results.
/// Return None when the peer cancels before offering attachments.
pub async fn receive_introduction(
  conn : &FrameStream,
  channel : @core.DeviceChannel,
) -> Bytes? {
  @async.with_timeout(120000, () => {
    for ;; {
      let frame = receive_share(conn, channel)
      match @core.parse_sharing_frame(frame) {
        Ok((1, _)) => return Some(frame)
        Ok((6, _)) => {
          println(
            "[Sharing] Peer canceled before introduction (CANCEL type 6, \{describe_sharing_bytes(frame)})",
          )
          return None
        }
        Ok((7, _)) =>
          println(
            "[Sharing] Ignoring PROGRESS_UPDATE (type 7) before introduction (\{describe_sharing_bytes(frame)})",
          )
        Ok((4, _)) if @core.parse_sharing_paired_result(frame) == Ok(1) =>
          println(
            "[Sharing] Ignoring repeated successful PAIRED_KEY_RESULT (type 4) before introduction (\{describe_sharing_bytes(frame)})",
          )
        Ok((kind, _)) =>
          raise TransportError(
            "unexpected Sharing frame before introduction (type \{kind}, \{describe_sharing_bytes(frame)})",
          )
        Err(error) =>
          raise TransportError(
            "invalid Sharing frame before introduction (\{error}, \{describe_sharing_bytes(frame)})",
          )
      }
    }
    abort("unreachable")
  })
}
