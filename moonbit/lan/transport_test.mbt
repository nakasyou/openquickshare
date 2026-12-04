///|
async test "TCP framed authenticated exchange" {
  let a_key = b"0123456789abcdef0123456789abcdef"
  let b_key = b"abcdef0123456789abcdef0123456789"
  @async.with_task_group() <| group => {
    let server = @socket.TcpServer(@socket.Addr::parse("127.0.0.1:0"))
    let addr = server.addr
    group.spawn_bg() <| () => {
      defer server.close()
      let (conn, _) = server.accept()
      defer conn.close()
      let channel = @core.DeviceChannel::new(b_key, a_key).unwrap()
      assert_eq(@lan.read_frame(conn), b"hello")
      assert_eq(@lan.read_secure(conn, channel), b"secure message")
      @lan.write_secure(conn, channel, b"secure reply")
    }
    group.spawn_bg() <| () => {
      let conn = @socket.Tcp::connect(addr)
      defer conn.close()
      let channel = @core.DeviceChannel::new(a_key, b_key).unwrap()
      @lan.write_frame(conn, b"hello")
      @lan.write_secure(conn, channel, b"secure message")
      assert_eq(@lan.read_secure(conn, channel), b"secure reply")
    }
  }
}

///|
async test "UKEY2 over TCP derives matching channel keys" {
  @async.with_task_group() <| group => {
    let server = @socket.TcpServer(@socket.Addr::parse("127.0.0.1:0"))
    let addr = server.addr
    group.spawn_bg() <| () => {
      defer server.close()
      let (conn, _) = server.accept()
      defer conn.close()
      let exchange = @lan.exchange_responder(conn)
      let msg = @lan.read_secure(conn, exchange.channel())
      assert_eq(msg, exchange.auth_secret())
      @lan.write_secure(conn, exchange.channel(), b"verified")
    }
    group.spawn_bg() <| () => {
      let conn = @socket.Tcp::connect(addr)
      defer conn.close()
      let exchange = @lan.exchange_initiator(conn)
      @lan.write_secure(conn, exchange.channel(), exchange.auth_secret())
      assert_eq(@lan.read_secure(conn, exchange.channel()), b"verified")
    }
  }
}

///|
async test "Nearby connection handshake over TCP" {
  @async.with_task_group() <| group => {
    let server = @socket.TcpServer(@socket.Addr::parse("127.0.0.1:0"))
    let addr = server.addr
    let request = @core.connection_request(
      b"PY01", b"OpenQuickShare", b"endpoint", 42, 5,
    )
    group.spawn_bg() <| () => {
      defer server.close()
      let (conn, _) = server.accept()
      defer conn.close()
      let (received, exchange) = @lan.connect_responder(conn)
      assert_eq(received, request)
      assert_eq(@lan.read_secure(conn, exchange.channel()), b"message")
    }
    group.spawn_bg() <| () => {
      let conn = @socket.Tcp::connect(addr)
      defer conn.close()
      let exchange = @lan.connect_initiator(conn, request)
      @lan.write_secure(conn, exchange.channel(), b"message")
    }
  }
}

///|
async test "introduction wait skips progress and repeated success, and handles cancel" {
  @async.with_task_group() <| group => {
    let server = @socket.TcpServer(@socket.Addr::parse("127.0.0.1:0"))
    let addr = server.addr
    let request = @core.connection_request(
      b"PY01", b"OpenQuickShare", b"endpoint", 42, 5,
    )
    group.spawn_bg() <| () => {
      defer server.close()
      let (conn, _) = server.accept()
      defer conn.close()
      let (_, exchange) = @lan.connect_responder(conn)
      let intro = @lan.receive_introduction(conn, exchange.channel()).unwrap()
      let files = @core.parse_sharing_introduction(intro).unwrap()
      assert_eq(files.length(), 2)
      assert_eq(files[1].name, b"b.bin")
      @lan.send_share(conn, exchange.channel(), @core.sharing_response(true))
      assert_true(@lan.receive_introduction(conn, exchange.channel()) is None)
    }
    group.spawn_bg() <| () => {
      let conn = @socket.Tcp::connect(addr)
      defer conn.close()
      let exchange = @lan.connect_initiator(conn, request)
      let files : Array[@core.ShareFile] = [
        {
          name: b"a.txt",
          size: 3UL,
          payload_id: 42UL,
          mime_type: b"application/octet-stream",
        },
        {
          name: b"b.bin",
          size: 2UL,
          payload_id: 43UL,
          mime_type: b"application/octet-stream",
        },
      ]
      let intro = @core.sharing_introduction(files).unwrap()
      // A repeated successful paired-key result with no OS info is 10 bytes.
      @lan.send_share(
        conn,
        exchange.channel(),
        b"\x08\x01\x12\x06\x08\x04\x2a\x02\x08\x01",
      )
      // Progress V1 type 7 uses field 7. A two-byte boolean yields 10 bytes.
      @lan.send_share(
        conn,
        exchange.channel(),
        b"\x08\x01\x12\x06\x08\x07\x3a\x02\x10\x01",
      )
      @lan.send_share(conn, exchange.channel(), intro)
      let response = @lan.receive_share(conn, exchange.channel())
      assert_true(@core.sharing_response_accepted(response).unwrap())
      @lan.send_share(conn, exchange.channel(), b"\x08\x01\x12\x02\x08\x06")
    }
  }
}

///|
async test "stream multiple files and empty file over encrypted TCP" {
  let dir = @fs.tmpdir(prefix="oqs-moonbit-")
  let input_path = "\{dir}/input"
  let out1_path = "\{dir}/output1"
  let out2_path = "\{dir}/output2"
  let out3_path = "\{dir}/output3"
  let content : Array[Byte] = []
  for i = 0; i < 70001; i = i + 1 {
    content.push((i % 251).to_byte())
  }
  let bytes = Bytes::from_array(content)
  @fs.write_file(input_path, bytes, create_mode=CreateNew)
  @async.with_task_group() <| group => {
    let server = @socket.TcpServer(@socket.Addr::parse("127.0.0.1:0"))
    let addr = server.addr
    group.spawn_bg() <| () => {
      defer server.close()
      let (conn, _) = server.accept()
      defer conn.close()
      let exchange = @lan.exchange_responder(conn)
      let out1 = @fs.create(out1_path, allow_existing=false)
      defer out1.close()
      let out2 = @fs.create(out2_path, allow_existing=false)
      defer out2.close()
      let out3 = @fs.create(out3_path, allow_existing=false)
      defer out3.close()
      let files = [
        @lan.IncomingFile::new(42UL, 70001UL, out1).unwrap(),
        @lan.IncomingFile::new(43UL, 0UL, out2).unwrap(),
        @lan.IncomingFile::new_text(44UL, 17UL, out3).unwrap(),
      ]
      @lan.receive_file_data(conn, exchange.channel(), files)
    }
    group.spawn_bg() <| () => {
      let conn = @socket.Tcp::connect(addr)
      defer conn.close()
      let exchange = @lan.exchange_initiator(conn)
      let file = @fs.open(input_path, mode=ReadOnly)
      defer file.close()
      let offsets : Array[UInt64] = []
      @lan.send_file_data(
        conn,
        exchange.channel(),
        file,
        42UL,
        70001UL,
        chunk_size=1024,
        on_progress=offset => offsets.push(offset),
      )
      assert_true(offsets.length() > 1)
      assert_eq(offsets[offsets.length() - 1], 70001UL)
      for i = 1; i < offsets.length(); i = i + 1 {
        assert_true(offsets[i] > offsets[i - 1])
      }
      assert_eq(
        @core.parse_payload_control(@lan.read_secure(conn, exchange.channel())).unwrap(),
        (42UL, 3),
      )
      let empty = @fs.create("\{dir}/empty", allow_existing=false)
      empty.close()
      let file2 = @fs.open("\{dir}/empty", mode=ReadOnly)
      defer file2.close()
      @lan.send_file_data(conn, exchange.channel(), file2, 43UL, 0UL)
      assert_eq(
        @core.parse_payload_control(@lan.read_secure(conn, exchange.channel())).unwrap(),
        (43UL, 3),
      )
      let text_chunk : @core.PayloadChunk = {
        id: 44UL,
        kind: 1,
        total_size: 17UL,
        offset: 0UL,
        index: 0UL,
        last: true,
        data: b"MoonBit-test-2026",
      }
      @lan.write_secure(
        conn,
        exchange.channel(),
        @core.payload_frame(text_chunk).unwrap(),
      )
      assert_eq(
        @core.parse_payload_control(@lan.read_secure(conn, exchange.channel())).unwrap(),
        (44UL, 3),
      )
    }
  }
  assert_eq(@fs.read_file(out3_path).binary(), b"MoonBit-test-2026")
  assert_eq(@fs.read_file(out1_path).binary(), bytes)
  assert_eq(@fs.read_file(out2_path).binary(), b"")
  @fs.remove(input_path)
  @fs.remove(out1_path)
  @fs.remove(out2_path)
  @fs.remove(out3_path)
  @fs.remove("\{dir}/empty")
  @fs.rmdir(dir)
}

///|
async test "manual paired-key negotiation produces matching PINs" {
  @async.with_task_group() <| group => {
    let server = @socket.TcpServer(@socket.Addr::parse("127.0.0.1:0"))
    let addr = server.addr
    group.spawn_bg() <| () => {
      defer server.close()
      let (conn, _) = server.accept()
      defer conn.close()
      let exchange = @lan.exchange_responder(conn)
      let pin = @lan.negotiate_manual_responder(conn, exchange)
      @lan.send_share(
        conn,
        exchange.channel(),
        @core.sharing_response(
          pin == @core.confirmation_pin(exchange.auth_secret()).unwrap(),
        ),
      )
    }
    group.spawn_bg() <| () => {
      let conn = @socket.Tcp::connect(addr)
      defer conn.close()
      let exchange = @lan.exchange_initiator(conn)
      let pin = @lan.negotiate_manual_initiator(conn, exchange)
      assert_eq(pin, @core.confirmation_pin(exchange.auth_secret()).unwrap())
      let response = @lan.receive_share(conn, exchange.channel())
      assert_true(@core.sharing_response_accepted(response).unwrap())
    }
  }
}

///|
async test "QR negotiation rejects a wrong receiver MAC" {
  @async.with_task_group() <| group => {
    let server = @socket.TcpServer(@socket.Addr::parse("127.0.0.1:0"))
    let addr = server.addr
    group.spawn_bg() <| () => {
      defer server.close()
      let (conn, _) = server.accept()
      defer conn.close()
      let exchange = @lan.exchange_responder(conn)
      let fake = @core.sharing_paired_key(
        b"signature",
        b"secret",
        Some(Bytes::make(16, b'\x00')),
      )
      @lan.send_share(conn, exchange.channel(), fake)
    }
    group.spawn_bg() <| () => {
      let conn = @socket.Tcp::connect(addr)
      defer conn.close()
      let exchange = @lan.exchange_initiator(conn)
      let identity = @core.QrIdentity::generate().unwrap()
      let rejected = try {
        @lan.negotiate_qr_initiator(conn, exchange, identity)
        false
      } catch {
        _ => true
      }
      assert_true(rejected)
    }
  }
}

///|
async test "receiver reports a file payload error" {
  let dir = @fs.tmpdir(prefix="oqs-receive-failure-")
  let output_path = "\{dir}/output"
  @async.with_task_group() <| group => {
    let server = @socket.TcpServer(@socket.Addr::parse("127.0.0.1:0"))
    let addr = server.addr
    group.spawn_bg() <| () => {
      defer server.close()
      let (conn, _) = server.accept()
      defer conn.close()
      let exchange = @lan.exchange_responder(conn)
      let out = @fs.create(output_path, allow_existing=false)
      defer out.close()
      let targets = [@lan.IncomingFile::new(99UL, 4UL, out).unwrap()]
      let failed = try {
        @lan.receive_file_data(conn, exchange.channel(), targets)
        false
      } catch {
        @lan.TransportError(_) => true
        _ => false
      }
      assert_true(failed)
    }
    group.spawn_bg() <| () => {
      let conn = @socket.Tcp::connect(addr)
      defer conn.close()
      let exchange = @lan.exchange_initiator(conn)
      let wrong : @core.PayloadChunk = {
        id: 99UL,
        kind: 2,
        total_size: 5UL,
        offset: 0UL,
        index: 0UL,
        last: false,
        data: b"x",
      }
      @lan.write_secure(
        conn,
        exchange.channel(),
        @core.payload_frame(wrong).unwrap(),
      )
      let control = @lan.read_secure(conn, exchange.channel())
      assert_eq(@core.parse_payload_control(control).unwrap(), (99UL, 1))
    }
  }
  @fs.remove(output_path)
  @fs.rmdir(dir)
}
