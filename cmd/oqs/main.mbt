///|
priv struct SendFile {
  file : @fs.File
  meta : @core.ShareFile
}

///|
fn random_id() -> UInt64 raise {
  let random = @seed.bytes(8, @random.source)
  let mut result = 0UL
  for byte in random {
    result = (result << 8) | byte.to_uint64()
  }
  result & 9223372036854775807UL
}

///|
fn basename(path : String) -> String {
  let mut name = ""
  for part in path.split("/") {
    name = part.to_owned()
  }
  name
}

///|
async fn main {
  let args = @argparse.Command(
    "oqs-send",
    about="Send files to a Quick Share peer at a known LAN address.",
    positionals=[
      PositionArg("host", num_args=@argparse.ValueRange::single()),
      PositionArg("port", num_args=@argparse.ValueRange::single()),
      PositionArg("file", num_args=@argparse.ValueRange(lower=1)),
    ],
  ).parse()
  guard args.values is { "host": [host], "port": [port], "file": paths, .. } else {
    fail("host, port and files are required")
  }
  let send_files : Array[SendFile] = []
  defer (for item in send_files {
    item.file.close()
  })
  let metadata : Array[@core.ShareFile] = []
  for path in paths {
    let name = basename(path)
    if name == "" || name == "." || name == ".." {
      fail("invalid file name")
    }
    let file = @fs.open(path, mode=ReadOnly)
    if file.kind() != @fs.Regular {
      file.close()
      fail("expected a regular file")
    }
    let size = file.size()
    if size < 0L {
      file.close()
      fail("invalid file size")
    }
    let meta : @core.ShareFile = {
      name: @utf8.encode(name),
      size: size.reinterpret_as_uint64(),
      payload_id: random_id(),
      mime_type: b"application/octet-stream",
    }
    send_files.push({ file, meta, })
    metadata.push(meta)
  }
  let intro = match @core.sharing_introduction(metadata) {
    Ok(v) => v
    Err(e) => fail(e)
  }
  let port = @string.parse_int(port)
  if port < 1 || port > 65535 {
    fail("invalid port")
  }
  let conn = @socket.Tcp::connect_to_host(host[:], port~)
  defer conn.close()
  let endpoint : Array[Byte] = [b'\x22']
  for byte in @seed.bytes(16, @random.source) {
    endpoint.push(byte)
  }
  let name = b"OpenQuickShare"
  endpoint.push(name.length().to_byte())
  for byte in name {
    endpoint.push(byte)
  }
  let request = @core.connection_request(
    b"MB01",
    name,
    Bytes::from_array(endpoint),
    (random_id() & 2147483647UL).to_int(),
    5,
  )
  let exchange = @async.with_timeout(15000, () => {
    @lan.connect_initiator(conn, request)
  })
  let pin = @async.with_timeout(30000, () => {
    @lan.negotiate_manual_initiator(conn, exchange)
  })
  println(
    "Confirmation PIN: \{pin / 1000}\{pin / 100 % 10}\{pin / 10 % 10}\{pin % 10}",
  )
  @lan.send_share(conn, exchange.channel(), intro)
  println("Compare the PIN on the receiving device. Continue? [y/N]")
  let response = @async.with_task_group() <| group => {
    let pending = group.spawn(() => @lan.receive_share(conn, exchange.channel()))
    let answer = @stdio.stdin.read_until("\n")
    if answer != Some("y") && answer != Some("Y") && answer != Some("yes") {
      fail("transfer cancelled")
    }
    pending.wait()
  }
  let accepted = match @core.sharing_response_accepted(response) {
    Ok(v) => v
    Err(e) => fail(e)
  }
  if !accepted {
    fail("receiver rejected transfer")
  }
  for item in send_files {
    @lan.send_file_data(
      conn,
      exchange.channel(),
      item.file,
      item.meta.payload_id,
      item.meta.size,
    )
  }
  let ids = metadata.map(fn(item) { item.payload_id })
  let confirmed = @async.with_timeout_opt(30000, () => {
    @lan.await_file_receipts(conn, exchange.channel(), ids)
  }) catch {
    err if @async.is_being_cancelled() => raise err
    @lan.ReceiptFailure(message) => fail(message)
    _ => None
  }
  if confirmed is Some(_) {
    println("Receiver confirmed all files.")
  } else {
    println("File bytes sent, but the receiver did not confirm completion.")
  }
}
