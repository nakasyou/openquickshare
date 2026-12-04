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
    "oqs-self-lan-send",
    about="Send files to a discovered LAN endpoint.",
    positionals=[
      PositionArg("windows_exe", num_args=@argparse.ValueRange::single()),
      PositionArg("endpoint", num_args=@argparse.ValueRange::single()),
      PositionArg("file", num_args=@argparse.ValueRange(lower=1)),
    ],
  ).parse()
  guard args.values
    is {
      "windows_exe": [windows_exe],
      "endpoint": [endpoint_id],
      "file": paths,
      ..
    } else {
    fail("endpoint and files are required")
  }
  println(
    "[LAN send] Starting: endpoint=\{endpoint_id}, files=\{paths.length()}, mode=self-share",
  )
  println("[LAN send] Loading local identity and trusted certificates")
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
    println("[LAN send] Prepared file: name=\{name}, size=\{size} bytes")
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
  println("[LAN send] Searching LAN for endpoint=\{endpoint_id}")
  let receiver = @lan.resolve_lan_endpoint(endpoint_id, log=message => {
    println("[LAN send] " + message)
  }) catch {
    err if @async.is_being_cancelled() => raise err
    err => {
      println(
        "Transfer failed: Could not find the receiver over Wi-Fi. Run Find again and retry. (\{err})",
      )
      raise err
    }
  }
  println(
    "[LAN send] Connecting: address=\{receiver.address}:\{receiver.port}, interface=\{receiver.interface_name}",
  )
  let conn = @socket.Tcp::connect_to_host(
    receiver.address[:],
    port=receiver.port,
  )
  println("[LAN send] TCP connected; preparing encrypted handshake")
  @async.with_task_group() <| group => {
    group.add_defer(() => conn.close())
    let name = b"OpenQuickShare"
    let endpoint = match trust.endpoint_info(name, @env.now() / 1000UL) {
      Ok(v) => v
      Err(e) => fail(e)
    }
    let request = @core.connection_request(
      b"MB01",
      name,
      endpoint,
      (random_id() & 2147483647UL).to_int(),
      5,
    )
    println("[LAN send] Negotiating Nearby connection and encryption")
    let exchange = @async.with_timeout(15000, () => {
      @lan.connect_initiator(conn, request)
    })
    println("[LAN send] Checking peer certificate and account identity")
    let verification = @async.with_timeout(30000, () => {
      @gapi.negotiate_trusted_initiator_detailed(
        conn,
        exchange,
        trust,
        receiver.endpoint_info,
      )
    })
    let verified = verification.self_share
    println(
      "[LAN send] Identity check: signature_verified=\{verification.signature_verified}, same_account=\{verified}",
    )
    if verification.signature_verified && !verified {
      println(
        "Peer signature matches a synchronized certificate; compare the PIN.",
      )
    }
    let pin = @core.confirmation_pin(exchange.auth_secret()).unwrap()
    println("[LAN send] Sending file introduction; awaiting receiver response")
    @lan.send_share(conn, exchange.channel(), intro)
    let response = if verified {
      println("Verified same-account device; sending without PIN confirmation.")
      @lan.receive_share(conn, exchange.channel())
    } else {
      println(
        "Confirmation PIN: \{pin / 1000}\{pin / 100 % 10}\{pin / 10 % 10}\{pin % 10}",
      )
      println("Compare the PIN on the receiving device. Continue? [y/N]")
      @async.with_task_group() <| pending_group => {
        let pending = pending_group.spawn(() => {
          @lan.receive_share(conn, exchange.channel())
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
    println(
      "[LAN send] Receiver accepted; sending \{send_files.length()} file(s)",
    )
    let progress = @lan.SendProgress::new(metadata.map(item => item.size))
    for item in send_files {
      progress.start_file()
      let file_name = @utf8.decode_lossy(item.meta.name[:])
      println(
        "[LAN send] Sending file: \{file_name}, size=\{item.meta.size} bytes",
      )
      @lan.send_file_data(
        conn,
        exchange.channel(),
        item.file,
        item.meta.payload_id,
        item.meta.size,
        on_progress=offset => progress.update(offset),
      )
      progress.finish_file(item.meta.size)
    }
    println(
      "[LAN send] File data sent; waiting up to 30s for receiver receipts",
    )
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
}
