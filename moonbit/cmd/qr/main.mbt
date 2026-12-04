///|
priv struct SendFile {
  file : @fs.File
  meta : @core.ShareFile
}

///|
fn random_id() -> UInt64 raise {
  let random = @seed.bytes(8, @random.source)
  let mut value = 0UL
  for b in random {
    value = (value << 8) | b.to_uint64()
  }
  value & 9223372036854775807UL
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
/// ANSI white background makes the quiet zone independent of terminal theme.
async fn print_qr(link : String) -> Unit {
  let qr = @qrc.encode_medium(link)
  let size = qr.size()
  for y = -4; y < size + 4; y = y + 1 {
    let line = StringBuilder()
    for x = -4; x < size + 4; x = x + 1 {
      let dark = x >= 0 && y >= 0 && x < size && y < size && qr.is_black(x, y)
      line.write_string(if dark { "\u001b[40m  " } else { "\u001b[47m  " })
    }
    line.write_string("\u001b[0m")
    @stdio.stdout.write(line.to_string() + "\n")
  }
}

///|
priv enum QrConnection {
  Lan(@socket.Tcp)
  Ble(@bluez.BleStream)
}

///|
fn QrConnection::stream(self : QrConnection) -> &@lan.FrameStream {
  match self {
    Lan(conn) => {
      let stream : &@lan.FrameStream = conn
      stream
    }
    Ble(conn) => {
      let stream : &@lan.FrameStream = conn
      stream
    }
  }
}

///|
async fn QrConnection::close(self : QrConnection) -> Unit {
  match self {
    Lan(conn) => conn.close()
    Ble(conn) => conn.close()
  }
}

///|
async fn authenticate_qr(
  conn : &@lan.FrameStream,
  identity : @core.QrIdentity,
  medium : Int32,
) -> @lan.Exchange {
  let endpoint : Array[Byte] = [b'\x22']
  for b in @seed.bytes(16, @random.source) {
    endpoint.push(b)
  }
  let name = b"OpenQuickShare"
  endpoint.push(name.length().to_byte())
  for b in name {
    endpoint.push(b)
  }
  let request = @core.connection_request(
    b"MB01",
    name,
    Bytes::from_array(endpoint),
    (random_id() & 2147483647UL).to_int(),
    medium,
  )
  let exchange = @async.with_timeout(10000, () => {
    @lan.connect_initiator(conn, request)
  })
  @async.with_timeout(15000, () => {
    @lan.negotiate_qr_initiator(conn, exchange, identity)
  })
  exchange
}

///|
async fn discover_qr(
  identity : @core.QrIdentity,
) -> (QrConnection, @lan.Exchange) {
  let mut last_endpoint = ""
  let mut last_attempt = 0UL
  let mut lan_warning = false
  let mut ble_warning = false
  for ;; {
    let started = @env.now()
    let lan_peers = @lan.scan_lan() catch {
      err if @async.is_cancellation_error(err) => raise err
      _ => {
        if !lan_warning {
          @stdio.stderr.write(
            "LAN discovery unavailable; continuing with BLE.\n",
          )
          lan_warning = true
        }
        []
      }
    }
    for peer in lan_peers {
      if !identity.matches_advertisement(peer.endpoint_info) {
        continue
      }
      let now = @env.now()
      let key = "lan:\{peer.endpoint}:\{peer.address}:\{peer.port}"
      if key == last_endpoint && now - last_attempt < 5000UL {
        continue
      }
      last_endpoint = key
      last_attempt = now
      let tcp = @async.with_timeout(5000, () => {
        @socket.Tcp::connect_to_host(peer.address[:], port=peer.port)
      }) catch {
        err if @async.is_cancellation_error(err) => raise err
        _ => continue
      }
      let conn = Lan(tcp)
      let exchange = authenticate_qr(conn.stream(), identity, 5) catch {
        err if @async.is_cancellation_error(err) => {
          @async.protect_from_cancel(() => conn.close())
          raise err
        }
        @lan.TransportError(message) => {
          @stdio.stderr.write("LAN QR authentication failed: \{message}\n")
          conn.close()
          continue
        }
        _ => {
          @stdio.stderr.write("LAN QR connection failed or timed out.\n")
          conn.close()
          continue
        }
      }
      return (conn, exchange)
    }
    let ble_peers = @bluez.scan_ble(2000) catch {
      err if @async.is_cancellation_error(err) => raise err
      _ => {
        if !ble_warning {
          @stdio.stderr.write(
            "BLE discovery unavailable; continuing with LAN.\n",
          )
          ble_warning = true
        }
        []
      }
    }
    for peer in ble_peers {
      if !identity.matches_advertisement(peer.endpoint_info) {
        continue
      }
      let now = @env.now()
      let key = "ble:\{peer.address}"
      if key == last_endpoint && now - last_attempt < 5000UL {
        continue
      }
      last_endpoint = key
      last_attempt = now
      let gatt = @async.with_timeout(10000, () => @bluez.Gatt::connect(peer)) catch {
        err if @async.is_cancellation_error(err) => raise err
        _ => continue
      }
      let stream = @async.with_timeout(10000, () => @bluez.BleStream::open(gatt)) catch {
        err if @async.is_cancellation_error(err) => {
          @async.protect_from_cancel(() => gatt.close())
          raise err
        }
        _ => {
          gatt.close()
          continue
        }
      }
      let conn = Ble(stream)
      let exchange = authenticate_qr(conn.stream(), identity, 4) catch {
        err if @async.is_cancellation_error(err) => {
          @async.protect_from_cancel(() => conn.close())
          raise err
        }
        @bluez.BusError(message) => {
          @stdio.stderr.write("BLE QR connection failed: \{message}\n")
          conn.close()
          continue
        }
        @lan.TransportError(message) => {
          @stdio.stderr.write("BLE QR authentication failed: \{message}\n")
          conn.close()
          continue
        }
        _ => {
          @stdio.stderr.write("BLE QR connection failed or timed out.\n")
          conn.close()
          continue
        }
      }
      return (conn, exchange)
    }
    if @env.now() - started < 1000UL {
      @async.sleep(1000)
    }
  }
  abort("unreachable")
}

///|
async fn main {
  let args = @argparse.Command(
    "oqs-qr-send",
    about="Send files after a nearby Android device scans a QR code.",
    options=[OptionArg("timeout")],
    positionals=[PositionArg("file", num_args=@argparse.ValueRange(lower=1))],
  ).parse()
  guard args.values is { "file": paths, .. } else {
    fail("at least one file is required")
  }
  let timeout = match args.values {
    { "timeout": [value], .. } =>
      match @core.parse_timeout_seconds(value) {
        Ok(ms) => ms
        Err(e) => fail(e)
      }
    _ => 120000
  }
  let files : Array[SendFile] = []
  defer (for item in files {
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
    files.push({ file, meta, })
    metadata.push(meta)
  }
  let intro = match @core.sharing_introduction(metadata) {
    Ok(v) => v
    Err(e) => fail(e)
  }
  let identity = match @core.QrIdentity::generate() {
    Ok(v) => v
    Err(e) => fail(e)
  }
  print_qr(identity.link())
  @stdio.stdout.write(
    "Scan this QR code with the receiving Android device.\nNearby link: \{identity.link()}\n",
  )
  let (conn, exchange) = @async.with_timeout(timeout, () => {
    discover_qr(identity)
  })
  @async.with_task_group() <| group => {
    group.add_defer(() => @async.protect_from_cancel(() => conn.close()))
    let stream = conn.stream()
    @stdio.stdout.write("QR receiver authenticated.\n")
    @lan.send_share(stream, exchange.channel(), intro)
    let response = @lan.receive_share(stream, exchange.channel())
    let accepted = match @core.sharing_response_accepted(response) {
      Ok(v) => v
      Err(e) => fail(e)
    }
    if !accepted {
      fail("receiver rejected transfer")
    }
    for item in files {
      @lan.send_file_data(
        stream,
        exchange.channel(),
        item.file,
        item.meta.payload_id,
        item.meta.size,
      )
    }
    let ids = metadata.map(fn(item) { item.payload_id })
    let confirmed = @async.with_timeout_opt(30000, () => {
      @lan.await_file_receipts(stream, exchange.channel(), ids)
    }) catch {
      err if @async.is_cancellation_error(err) => raise err
      @lan.ReceiptFailure(message) => fail(message)
      _ => None
    }
    if confirmed is Some(_) {
      println("Receiver confirmed all files.")
    } else {
      println("File bytes sent, but the receiver did not confirm completion.")
    }
  }
}
