///|
async fn main {
  run() catch {
    @gapi.GoogleError(message) => fail("[Receive] Google identity: \{message}")
    @bluez.BusError(message) => fail("BLE error: \{message}")
    err => raise err
  }
}

///|
async fn run() -> Unit {
  let args = @argparse.Command(
    "oqs-self-receive",
    about="Receive one Quick Share transfer over BLE.",
    positionals=[
      PositionArg("windows_exe", num_args=@argparse.ValueRange::single()),
      PositionArg("directory", num_args=@argparse.ValueRange::single()),
    ],
  ).parse()
  guard args.values
    is { "windows_exe": [windows_exe], "directory": [directory], .. } else {
    fail("windows_exe and directory are required")
  }
  println(
    "[Receive] Starting with Bluetooth: directory=\{directory}, mode=self-share",
  )
  println("[Receive] Loading local identity and trusted certificates")
  let t_ident = @env.now()
  let client = @gapi.configured_client(windows_exe)
  println("[Receive] Refreshing Google identity if needed...")
  let t_refresh = @env.now()
  @gapi.refresh_identity_if_needed(client)
  println(
    "[Receive] Identity refresh done (\{@env.now() - t_refresh}ms); loading trust context...",
  )
  let t_trust = @env.now()
  let trust = @gapi.load_trust(client)
  println(
    "[Receive] Trust context loaded (\{@env.now() - t_trust}ms, total=\{@env.now() - t_ident}ms, identities=\{trust.identity_count()})",
  )
  if trust.identity_count() == 0 {
    fail("no active local self-share identity")
  }
  let local_info = match
    trust.endpoint_info(b"OpenQuickShare", @env.now() / 1000UL) {
    Ok(v) => v
    Err(e) => fail(e)
  }
  let bytes = @seed.bytes(4, @random.source)
  let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
  let endpoint : Array[Byte] = []
  for b in bytes {
    endpoint.push(alphabet[b.to_int() % 36])
  }
  let ad = match
    @core.ble_advertisement(
      Bytes::from_array(endpoint),
      local_info,
      @seed.bytes(2, @random.source),
    ) {
    Ok(v) => v
    Err(e) => fail(e)
  }
  let t_ble = @env.now()
  println("[Receive] Starting BLE GATT peripheral and advertisement...")
  let peripheral = @bluez.Peripheral::start(ad)
  defer peripheral.close()
  println(
    "Listening as OpenQuickShare over BLE (startup=\{@env.now() - t_ble}ms)",
  )
  @async.with_task_group() <| group => {
    group.spawn_bg(no_wait=true, () => peripheral.serve())
    let t_accept = @env.now()
    println("[Receive] Waiting for sender to connect over BLE...")
    let conn = @bluez.PeripheralStream::accept(peripheral)
    println(
      "[Receive] Sender connected over Bluetooth (\{@env.now() - t_accept}ms)",
    )
    receive_one(conn, directory, trust, Bytes::from_array(endpoint))
  }
}

///|
async fn receive_one(
  conn : &@lan.FrameStream,
  directory : String,
  trust : @gapi.TrustContext,
  local_endpoint : Bytes,
) -> Unit {
  let t_neg = @env.now()
  println("[Receive] Negotiating Nearby connection and encryption")
  let (request, exchange) = @async.with_timeout(60000, () => {
    @lan.connect_responder(conn)
  })
  println(
    "[Receive] Nearby connection and encryption ready (\{@env.now() - t_neg}ms)",
  )
  let remote_endpoint = match @core.connection_request_id(request) {
    Ok(v) => v
    Err(e) => fail(e)
  }
  let session = @lan.UpgradeStream::new(
    conn,
    exchange.channel(),
    local_endpoint,
    remote_endpoint,
    allow_offer=true,
  )
  @async.with_task_group() <| group => {
    group.add_defer(() => session.close())
    group.spawn_bg(no_wait=true, () => session.run())
    println(
      "[Bandwidth upgrade] Peer supported media: \{@core.connection_request_mediums(request)}",
    )
    if @core.connection_request_supports(request, 5) {
      println("[Receive] Offering LAN upgrade to sender")
      group.spawn_bg(no_wait=true, () => session.offer_lan())
    }
    let t_id = @env.now()
    println("[Receive] Checking peer certificate and account identity")
    let remote = match @core.connection_request_endpoint(request) {
      Ok(v) => v
      Err(e) => fail(e)
    }
    let verification = @async.with_timeout(90000, () => {
      @gapi.negotiate_trusted_responder_detailed(
        session, exchange, trust, remote,
      )
    })
    let verified = verification.self_share
    println(
      "[Receive] Identity check: signature_verified=\{verification.signature_verified}, same_account=\{verified} (\{@env.now() - t_id}ms)",
    )
    if verification.signature_verified && !verified {
      println(
        "Peer signature matches a synchronized certificate; compare the PIN.",
      )
    }
    let pin = @core.confirmation_pin(exchange.auth_secret()).unwrap()
    println(
      "Confirmation PIN: \{pin / 1000}\{pin / 100 % 10}\{pin / 10 % 10}\{pin % 10}",
    )
    let t_intro = @env.now()
    println("[Receive] Waiting for file introduction")
    guard @lan.receive_introduction(session, exchange.channel()) is Some(intro) else {
      return
    }
    println(
      "[Receive] Received file introduction (\{intro.length()} bytes, \{@env.now() - t_intro}ms)",
    )
    let files = match @core.parse_sharing_items(intro) {
      Ok(v) => v
      Err(e) => fail(e)
    }
    let names : Array[String] = []
    for file in files {
      let name = @utf8.decode(file.name)
      if name == "" ||
        name == "." ||
        name == ".." ||
        name.contains("/") ||
        name.contains("\\") ||
        name.contains("\u{0}") {
        fail("unsafe incoming file name")
      }
      names.push(name)
      println("[Receive] Incoming file: \{name}, size=\{file.size} bytes")
    }
    if verified {
      println("Verified same-account device; accepting automatically.")
    } else {
      println("Compare the PIN on the sender. Accept these files? [y/N]")
      let answer = @stdio.stdin.read_until("\n")
      if answer != Some("y") && answer != Some("Y") && answer != Some("yes") {
        @lan.send_share(
          session,
          exchange.channel(),
          @core.sharing_response(false),
        )
        fail("transfer declined")
      }
    }
    if !@fs.exists(directory) {
      @fs.mkdir(directory, recursive=true)
    }
    println("[Receive] Accepted; receiving \{files.length()} file(s)")
    let outputs : Array[@fs.File] = []
    let created : Array[String] = []
    let targets : Array[@lan.IncomingFile] = []
    defer (for output in outputs {
      output.close()
    })
    errdefer {
      for output in outputs {
        output.close()
      }
      outputs.clear()
      for path in created {
        @fs.remove(path) catch {
          _ => ()
        }
      }
    }
    {
      for i = 0; i < files.length(); i = i + 1 {
        let path = "\{directory}/\{names[i]}"
        println("[Receive] Writing file: \{path}, size=\{files[i].size} bytes")
        let output = @fs.create(path, allow_existing=false)
        outputs.push(output)
        created.push(path)
        let target = match
          (if files[i].is_text {
            @lan.IncomingFile::new_text(
              files[i].payload_id,
              files[i].size,
              output,
            )
          } else {
            @lan.IncomingFile::new(files[i].payload_id, files[i].size, output)
          }) {
          Ok(v) => v
          Err(e) => fail(e)
        }
        targets.push(target)
      }
      let progress = @lan.ReceiveProgress::new(files.map(item => item.size))
      @lan.send_share(session, exchange.channel(), @core.sharing_response(true))
      @lan.receive_file_data(session, exchange.channel(), targets, on_progress=() => {
        progress.update(targets)
      })
    }
    println("Received \{files.length()} file(s).")
  }
}
