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
  run() catch {
    @bluez.BusError(message) => fail("BLE error: \{message}")
    @lan.TransportError(message) => fail("Transport error: \{message}")
    err => raise err
  }
}

///|
async fn run() -> Unit {
  let args = @argparse.Command(
    "oqs-self-ble-send",
    about="Send files to a Quick Share BLE address.",
    positionals=[
      PositionArg("windows_exe", num_args=@argparse.ValueRange::single()),
      PositionArg("address", num_args=@argparse.ValueRange::single()),
      PositionArg("file", num_args=@argparse.ValueRange(lower=1)),
    ],
  ).parse()
  guard args.values
    is { "windows_exe": [windows_exe], "address": [address], "file": paths, .. } else {
    fail("BLE address and files are required")
  }
  let client = @gapi.configured_client(windows_exe)
  @gapi.refresh_identity_if_needed(client)
  let trust = @gapi.load_trust(client)
  if trust.identity_count() == 0 {
    fail("no active local self-share identity")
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
  println("Scanning for BLE receiver \{address}...")
  let (gatt, receiver) = @bluez.Gatt::discover_and_connect(address, log=message => {
    println("[BLE discovery] " + message)
  }) catch {
    @bluez.BusError(message) =>
      fail(
        "BLE error: " +
        message +
        ". For Android, open Quick Share’s Receive screen and scan again.",
      )
    err => raise err
  }
  let mut opened = false
  errdefer (if !opened { @async.protect_from_cancel(() => gatt.close()) })
  let conn = @async.with_timeout(20000, () => @bluez.BleStream::open(gatt))
  opened = true
  @async.with_task_group() <| group => {
    group.add_defer(() => @async.protect_from_cancel(() => conn.close()))
    let name = b"OpenQuickShare"
    let endpoint = match trust.endpoint_info(name, @env.now() / 1000UL) {
      Ok(v) => v
      Err(e) => fail(e)
    }
    let request = @core.connection_request_with_media(
      b"MB01",
      name,
      endpoint,
      (random_id() & 2147483647UL).to_int(),
      [4, 5],
    )
    let exchange = @async.with_timeout(60000, () => {
      @lan.connect_initiator(conn, request)
    })
    let remote_endpoint = match @core.ble_endpoint_id(receiver.service_data) {
      Some(value) => value
      None => fail("receiver did not advertise an endpoint ID")
    }
    let session = @lan.UpgradeStream::new(
      conn,
      exchange.channel(),
      b"MB01",
      remote_endpoint,
      allow_offer=true,
    )
    group.add_defer(() => session.close())
    group.spawn_bg(no_wait=true, () => session.run())
    @lan.write_secure(session, exchange.channel(), @core.upgrade_lan_request())
    println("[Bandwidth upgrade] Requested Wi-Fi LAN from receiver")
    let verification = @async.with_timeout(90000, () => {
      @gapi.negotiate_trusted_initiator_detailed(
        session,
        exchange,
        trust,
        receiver.endpoint_info,
      )
    })
    let verified = verification.self_share
    if verification.signature_verified && !verified {
      println(
        "Peer signature matches a synchronized certificate; compare the PIN.",
      )
    }
    let pin = @core.confirmation_pin(exchange.auth_secret()).unwrap()
    @lan.send_share(session, exchange.channel(), intro)
    let response = if verified {
      println("Verified same-account device; sending without PIN confirmation.")
      @lan.receive_share(session, exchange.channel())
    } else {
      println(
        "Confirmation PIN: \{pin / 1000}\{pin / 100 % 10}\{pin / 10 % 10}\{pin % 10}",
      )
      println("Compare the PIN on the receiving device. Continue? [y/N]")
      @async.with_task_group() <| pending_group => {
        let pending = pending_group.spawn(() => {
          @lan.receive_share(session, exchange.channel())
        })
        let answer = @stdio.stdin.read_until("\n")
        if answer != Some("y") && answer != Some("Y") && answer != Some("yes") {
          fail("transfer cancelled")
        }
        pending.wait()
      }
    }
    let accepted = match @core.sharing_response_accepted(response) {
      Ok(v) => v
      Err(e) => fail(e)
    }
    if !accepted {
      fail("receiver rejected transfer")
    }
    let progress = @lan.SendProgress::new(metadata.map(item => item.size))
    for item in send_files {
      progress.start_file()
      @lan.send_file_data(
        session,
        exchange.channel(),
        item.file,
        item.meta.payload_id,
        item.meta.size,
        chunk_size=1024,
        chunk_size_provider=() => if session.upgraded() { 65536 } else { 1024 },
        on_progress=offset => progress.update(offset),
      )
      progress.finish_file(item.meta.size)
    }
    let ids = metadata.map(fn(item) { item.payload_id })
    let confirmed = @async.with_timeout_opt(30000, () => {
      @lan.await_file_receipts(session, exchange.channel(), ids)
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
}
