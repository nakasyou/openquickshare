///|
async fn main {
  let args = @argparse.Command(
    "oqs-receive",
    about="Receive Quick Share transfers over LAN.",
    flags=[FlagArg("once")],
    options=[OptionArg("advertise-ip")],
    positionals=[
      PositionArg("address", num_args=@argparse.ValueRange::single()),
      PositionArg("directory", num_args=@argparse.ValueRange::single()),
    ],
  ).parse()
  guard args.values is { "address": [address], "directory": [directory], .. } else {
    fail("address and directory are required")
  }
  println(
    "[LAN receive] Starting: listen=\{address}, directory=\{directory}, mode=manual",
  )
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
      @seed.bytes(16, @random.source),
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
        serve_connection(conn, directory)
        break
      }
      serve_connection(conn, directory) catch {
        err if @async.is_being_cancelled() => raise err
        err => println("Transfer failed: \{err}")
      }
    }
  }
}

///|
async fn serve_connection(conn : @socket.Tcp, directory : String) -> Unit {
  defer conn.close()
  receive_one(conn, directory)
}

///|
async fn receive_one(conn : @socket.Tcp, directory : String) -> Unit {
  println("[LAN receive] Negotiating Nearby connection and encryption")
  let (_, exchange) = @async.with_timeout(15000, () => {
    @lan.connect_responder(conn)
  })
  println("[LAN receive] Performing manual verification")
  let pin = @async.with_timeout(30000, () => {
    @lan.negotiate_manual_responder(conn, exchange)
  })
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
  println("Compare the PIN on the sender. Accept these files? [y/N]")
  let answer = @stdio.stdin.read_until("\n")
  if answer != Some("y") && answer != Some("Y") && answer != Some("yes") {
    @lan.send_share(conn, exchange.channel(), @core.sharing_response(false))
    fail("transfer declined")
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
