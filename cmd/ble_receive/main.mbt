///|
async fn main {
  run() catch {
    @bluez.BusError(message) => fail("BLE error: \{message}")
    err => raise err
  }
}

///|
async fn run() -> Unit {
  let args = @argparse.Command(
    "oqs-receive",
    about="Receive one Quick Share transfer over BLE.",
    positionals=[
      PositionArg("directory", num_args=@argparse.ValueRange::single()),
    ],
  ).parse()
  guard args.values is { "directory": [directory], .. } else {
    fail("directory is required")
  }
  println(
    "[Receive] Starting with Bluetooth: directory=\{directory}, mode=manual",
  )
  let bytes = @seed.bytes(4, @random.source)
  let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
  let endpoint : Array[Byte] = []
  for b in bytes {
    endpoint.push(alphabet[b.to_int() % 36])
  }
  let info = b"\x22" + @seed.bytes(16, @random.source) + b"\x0eOpenQuickShare"
  let ad = @core.ble_advertisement(
    Bytes::from_array(endpoint),
    info,
    @seed.bytes(2, @random.source),
  ).unwrap()
  let peripheral = @bluez.Peripheral::start(ad)
  defer peripheral.close()
  println("Listening as OpenQuickShare over BLE")
  @async.with_task_group() <| group => {
    group.spawn_bg(no_wait=true, () => peripheral.serve())
    let conn = @bluez.PeripheralStream::accept(peripheral)
    println("[Receive] Sender connected over Bluetooth")
    receive_one(conn, directory, Bytes::from_array(endpoint))
  }
}

///|
async fn receive_one(
  conn : &@lan.FrameStream,
  directory : String,
  local_endpoint : Bytes,
) -> Unit {
  println("[Receive] Negotiating Nearby connection and encryption")
  let (request, exchange) = @async.with_timeout(60000, () => {
    @lan.connect_responder(conn)
  })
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
    println("[Receive] Performing manual verification")
    let pin = @async.with_timeout(90000, () => {
      @lan.negotiate_manual_responder(session, exchange)
    })
    println(
      "Confirmation PIN: \{pin / 1000}\{pin / 100 % 10}\{pin / 10 % 10}\{pin % 10}",
    )
    println("[Receive] Waiting for file introduction")
    guard @lan.receive_introduction(session, exchange.channel()) is Some(intro) else {
      return
    }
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
