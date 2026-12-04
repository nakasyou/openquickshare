///|
/// A previously opened output file and the metadata accepted by the receiver.
/// The caller owns the file and must close it and remove partial files on error.
pub struct IncomingFile {
  id : UInt64
  size : UInt64
  kind : Int32
  file : @fs.File
  mut offset : UInt64
  mut complete : Bool
}

///|
pub fn IncomingFile::new(
  id : UInt64,
  size : UInt64,
  file : @fs.File,
) -> Result[IncomingFile, String] {
  if size > 9223372036854775807UL {
    return Err("invalid file size")
  }
  Ok({ id, size, kind: 2, file, offset: 0UL, complete: false, })
}

///|
/// A text attachment uses a Connections BYTES payload.
pub fn IncomingFile::new_text(
  id : UInt64,
  size : UInt64,
  file : @fs.File,
) -> Result[IncomingFile, String] {
  let target = match IncomingFile::new(id, size, file) {
    Ok(v) => v
    Err(e) => return Err(e)
  }
  Ok({
    id: target.id,
    size: target.size,
    kind: 1,
    file: target.file,
    offset: 0UL,
    complete: false,
  })
}

///|
/// Stream one file without buffering it in memory. The file must already be open.
pub async fn send_file_data(
  conn : &FrameStream,
  channel : @core.DeviceChannel,
  file : @fs.File,
  id : UInt64,
  size : UInt64,
  chunk_size~ : Int32 = 65536,
  chunk_size_provider~ : () -> Int32 = () => chunk_size,
  on_progress~ : (UInt64) -> Unit = _ => (),
) -> Unit {
  if chunk_size < 1 || chunk_size > 65536 {
    raise TransportError("invalid chunk size")
  }
  if size > 9223372036854775807UL {
    raise TransportError("invalid file size")
  }
  let mut offset = 0UL
  let mut index = 0UL
  while true {
    let current_chunk_size = chunk_size_provider()
    if current_chunk_size < 1 || current_chunk_size > 65536 {
      raise TransportError("invalid dynamic chunk size")
    }
    match file.read_some(max_len=current_chunk_size) {
      None => break
      Some(data) => {
        if data.length().to_uint64() > size - offset {
          raise TransportError("file grew during transfer")
        }
        let chunk : @core.PayloadChunk = {
          id,
          kind: 2,
          total_size: size,
          offset,
          index,
          last: false,
          data,
        }
        let frame = match @core.payload_frame(chunk) {
          Ok(v) => v
          Err(e) => raise TransportError(e)
        }
        write_secure(conn, channel, frame)
        offset += data.length().to_uint64()
        on_progress(offset)
        index += 1UL
      }
    }
  }
  if offset != size {
    raise TransportError("file shrank during transfer")
  }
  let chunk : @core.PayloadChunk = {
    id,
    kind: 2,
    total_size: size,
    offset,
    index,
    last: true,
    data: b"",
  }
  let frame = match @core.payload_frame(chunk) {
    Ok(v) => v
    Err(e) => raise TransportError(e)
  }
  write_secure(conn, channel, frame)
}

///|
/// Receive accepted file payloads, including interleaved chunks and empty files.
/// Targets are open handles; caller controls naming, exclusivity, and cleanup.
pub async fn receive_file_data(
  conn : &FrameStream,
  channel : @core.DeviceChannel,
  files : Array[IncomingFile],
  on_progress~ : () -> Unit = () => (),
) -> Unit {
  if files.length() == 0 {
    raise TransportError("no incoming files")
  }
  for i = 0; i < files.length(); i = i + 1 {
    if files[i].offset != 0UL || files[i].complete {
      raise TransportError("incoming file already used")
    }
    for j = 0; j < i; j = j + 1 {
      if files[i].id == files[j].id {
        raise TransportError("duplicate payload ID")
      }
    }
  }
  receive_file_data_impl(conn, channel, files, on_progress) catch {
    err if @async.is_being_cancelled() => raise err
    err => {
      for target in files {
        if !target.complete {
          @async.with_timeout(3000, () => {
            write_secure(conn, channel, @core.payload_failed_ack(target.id))
          }) catch {
            err if @async.is_being_cancelled() => raise err
            _ => ()
          }
          break
        }
      }
      raise err
    }
  }
}

///|
async fn receive_file_data_impl(
  conn : &FrameStream,
  channel : @core.DeviceChannel,
  files : Array[IncomingFile],
  on_progress : () -> Unit,
) -> Unit {
  let mut remaining = files.length()
  while remaining > 0 {
    let frame = @async.with_timeout(120000, () => read_secure(conn, channel))
    let (kind, _) = match @core.parse_offline_frame(frame) {
      Ok(v) => v
      Err(e) => raise TransportError(e)
    }
    if kind == 5 {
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
        let mut found = -1
        for i = 0; i < files.length(); i = i + 1 {
          if files[i].id == chunk.id {
            found = i
          }
        }
        if found >= 0 {
          let target = files[found]
          if target.complete ||
            chunk.kind != target.kind ||
            chunk.total_size != target.size ||
            chunk.offset != target.offset {
            raise TransportError("invalid incoming file payload")
          }
          target.file.write(chunk.data)
          target.offset += chunk.data.length().to_uint64()
          if chunk.last {
            target.complete = true
            write_secure(conn, channel, @core.payload_received_ack(target.id))
            remaining -= 1
          }
          on_progress()
        }
      }
    }
  }
}

///|
/// The peer explicitly reported a failed or cancelled file transfer.
pub suberror ReceiptFailure {
  ReceiptFailure(String)
}

///|
/// Wait for acknowledgement of each outgoing file; reject peer errors and cancellations.
pub async fn await_file_receipts(
  conn : &FrameStream,
  channel : @core.DeviceChannel,
  ids : Array[UInt64],
) -> Unit {
  let pending = ids.copy()
  while pending.length() > 0 {
    let frame = @async.with_timeout(120000, () => read_secure(conn, channel))
    let (kind, _) = match @core.parse_offline_frame(frame) {
      Ok(v) => v
      Err(e) => raise TransportError(e)
    }
    if kind == 5 {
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
      if packet_type == 2 || packet_type == 3 {
        let (id, event) = match @core.parse_payload_control(frame) {
          Ok(v) => v
          Err(e) => raise TransportError(e)
        }
        for i = 0; i < pending.length(); i = i + 1 {
          if pending[i] == id {
            if event != 3 {
              raise ReceiptFailure(
                "receiver reported a failed or cancelled file",
              )
            }
            pending.remove(i) |> ignore
            break
          }
        }
      }
    }
  }
}
