///|
async fn main {
  run() catch {
    @gapi.GoogleError(message) =>
      fail("[LAN receive] Google identity: \{message}")
    err => raise err
  }
}

///|
async fn run() -> Unit {
  let args = @argparse.Command(
    "oqs-self-receive",
    about="Receive Quick Share transfers over LAN.",
    flags=[FlagArg("once")],
    options=[OptionArg("advertise-ip")],
    positionals=[
      PositionArg("windows_exe", num_args=@argparse.ValueRange::single()),
      PositionArg("address", num_args=@argparse.ValueRange::single()),
      PositionArg("directory", num_args=@argparse.ValueRange::single()),
    ],
  ).parse()
  guard args.values
    is {
      "windows_exe": [windows_exe],
      "address": [address],
      "directory": [directory],
      ..
    } else {
    fail("address and directory are required")
  }
  println(
    "[LAN receive] Starting: listen=\{address}, directory=\{directory}, mode=self-share",
  )
  println("[LAN receive] Loading local identity and trusted certificates")
  let client = @gapi.configured_client(windows_exe)
  @gapi.refresh_identity_if_needed(client)
  let trust = @gapi.load_trust(client)
  if trust.identity_count() == 0 {
    fail("no active local self-share identity")
  }
  let local_info = match
    trust.endpoint_info(b"OpenQuickShare", @env.now() / 1000UL) {
    Ok(v) => v
    Err(e) => fail(e)
  }
  let server = @socket.TcpServer(@socket.Addr::parse(address))
  defer server.close()
  let bytes = @seed.bytes(4, @random.source)
  let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
  let endpoint : Array[Byte] = []
  for b in bytes {
    endpoint.push(alphabet[b.to_int() % 36])
  }
  let ad = match
    @core.lan_advertisement(
      Bytes::from_array(endpoint),
      b"OpenQuickShare",
      local_info[1:17].to_owned(),
    ) {
    Ok(v) => v
    Err(e) => fail(e)
  }
  let endpoint_text = @utf8.decode(Bytes::from_array(endpoint))
  let addresses = match args.values {
    { "advertise-ip": [ip], .. } => [ip]
    _ => @lan.physical_ipv4_addresses()
  }
  if addresses.is_empty() {
    fail("no physical IPv4 interface found; specify --advertise-ip")
  }
  @async.with_task_group() <| group => {
    for ip in addresses {
      println(
        "[LAN receive] Advertising on \{ip}:\{server.addr.port()} as \{endpoint_text}",
      )
      group.spawn_bg(no_wait=true, () => {
        @lan.advertise_mdns(ip, server.addr.port(), endpoint_text, ad)
      })
    }
    println("Listening as OpenQuickShare on \{server.addr}")
    let once = args.flags is { "once": true, .. }
    while true {
      let (conn, peer_addr) = server.accept()
      println("[LAN receive] Connection from \{peer_addr}")
      if once {
        serve_connection(conn, directory, trust)
        break
      }
      serve_connection(conn, directory, trust) catch {
        err if @async.is_being_cancelled() => raise err
        err => println("Transfer failed: \{err}")
      }
    }
  }
}

///|
async fn serve_connection(
  conn : @socket.Tcp,
  directory : String,
  trust : @gapi.TrustContext,
) -> Unit {
  defer conn.close()
  receive_one(conn, directory, trust)
}

///|
async fn receive_one(
  conn : @socket.Tcp,
  directory : String,
  trust : @gapi.TrustContext,
) -> Unit {
  println("[LAN receive] Negotiating Nearby connection and encryption")
  let (request, exchange) = @async.with_timeout(15000, () => {
    @lan.connect_responder(conn)
  })
  let remote = match @core.connection_request_endpoint(request) {
    Ok(v) => v
    Err(e) => fail(e)
  }
  println("[LAN receive] Checking peer certificate and account identity")
  let verification = @async.with_timeout(30000, () => {
    @gapi.negotiate_trusted_responder_detailed(conn, exchange, trust, remote)
  })
  let verified = verification.self_share
  println(
    "[LAN receive] Identity check: signature_verified=\{verification.signature_verified}, same_account=\{verified}",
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
  println("[LAN receive] Waiting for file introduction")
  guard @lan.receive_introduction(conn, exchange.channel()) is Some(intro) else {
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
    println("[LAN receive] Incoming file: \{name}, size=\{file.size} bytes")
  }
  if verified {
    println("Verified same-account device; accepting automatically.")
  } else {
    println("Compare the PIN on the sender. Accept these files? [y/N]")
    let answer = @stdio.stdin.read_until("\n")
    if answer != Some("y") && answer != Some("Y") && answer != Some("yes") {
      @lan.send_share(conn, exchange.channel(), @core.sharing_response(false))
      fail("transfer declined")
    }
  }
  if !@fs.exists(directory) {
    @fs.mkdir(directory, recursive=true)
  }
  println("[LAN receive] Accepted; receiving \{files.length()} file(s)")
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
      println(
        "[LAN receive] Writing file: \{path}, size=\{files[i].size} bytes",
      )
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
    @lan.send_share(conn, exchange.channel(), @core.sharing_response(true))
    @lan.receive_file_data(conn, exchange.channel(), targets, on_progress=() => {
      progress.update(targets)
    })
  }
  println("Received \{files.length()} file(s).")
}
