///|
async test "Wi-Fi Direct link-encrypted mode transfers both ways" {
  let a_key = b"0123456789abcdef0123456789abcdef"
  let b_key = b"abcdef0123456789abcdef0123456789"
  @async.with_timeout(10000, () => {
    @async.with_task_group() <| group => {
      let listener = @socket.TcpServer(@socket.Addr::parse("127.0.0.1:0"))
      defer listener.close()
      let prior_a = @socket.Tcp::connect(listener.addr)
      defer prior_a.close()
      let (prior_b, _) = listener.accept()
      defer prior_b.close()
      let next_a = @socket.Tcp::connect(listener.addr)
      let (next_b, _) = listener.accept()
      let a_channel = @core.DeviceChannel::new(a_key, b_key).unwrap()
      let b_channel = @core.DeviceChannel::new(b_key, a_key).unwrap()
      let a = UpgradeStream::new(prior_a, a_channel, b"CLNT", b"SRVR")
      let b = UpgradeStream::new(prior_b, b_channel, b"SRVR", b"CLNT")
      group.add_defer(() => a.close())
      group.add_defer(() => b.close())
      let transition = group.spawn(() => {
        a.finish_transition(next_a, false, disable_encryption=true)
      })
      b.finish_transition(next_b, false, disable_encryption=true)
      transition.wait()
      group.spawn_bg(no_wait=true, () => a.run())
      group.spawn_bg(no_wait=true, () => b.run())
      let message = @core.offline_frame(5, 6, b"\x08\x01")
      write_secure(a, a_channel, message)
      assert_eq(read_secure(b, b_channel), message)
      write_secure(b, b_channel, message)
      assert_eq(read_secure(a, a_channel), message)
    }
  })
}

///|
async test "peer can resume LAN payloads after the plaintext BLE disconnect" {
  let a_key = b"0123456789abcdef0123456789abcdef"
  let b_key = b"abcdef0123456789abcdef0123456789"
  @async.with_timeout(5000, () => {
    @async.with_task_group() <| group => {
      let listener = @socket.TcpServer(@socket.Addr::parse("127.0.0.1:0"))
      defer listener.close()
      let prior = @socket.Tcp::connect(listener.addr)
      defer prior.close()
      let (peer_prior, _) = listener.accept()
      defer peer_prior.close()
      let next = @socket.Tcp::connect(listener.addr)
      defer next.close()
      let (peer_next, _) = listener.accept()
      defer peer_next.close()
      let channel = @core.DeviceChannel::new(a_key, b_key).unwrap()
      let peer_channel = @core.DeviceChannel::new(b_key, a_key).unwrap()
      let session = UpgradeStream::new(prior, channel, b"CLNT", b"SRVR")
      group.add_defer(() => session.close())
      let transition = group.spawn(() => session.finish_transition(next, true))
      assert_true(
        @core.parse_upgrade_event(read_secure(peer_prior, peer_channel))
        is Ok(LastWrite),
      )
      assert_true(
        @core.parse_upgrade_event(read_secure(peer_prior, peer_channel))
        is Ok(SafeToClose),
      )
      write_secure(peer_prior, peer_channel, @core.upgrade_event_frame(3))
      let disconnect = b"\x08\x01\x12\x08\x08\x06\x3a\x04\x08\x00\x10\x00"
      write_frame(peer_prior, disconnect)
      assert_eq(read_frame(peer_prior), disconnect)
      transition.wait()
      group.spawn_bg(no_wait=true, () => session.run())
      let result = @core.sharing_paired_result(1).unwrap()
      send_share(peer_next, peer_channel, result)
      assert_eq(receive_share(session, channel), result)
      send_share(session, channel, result)
      assert_eq(receive_share(peer_next, peer_channel), result)
    }
  })
}

///|
async test "bidirectional encrypted messages survive LAN upgrade" {
  let ips = physical_ipv4_addresses()
  if ips.is_empty() {
    return
  }
  let a_key = b"0123456789abcdef0123456789abcdef"
  let b_key = b"abcdef0123456789abcdef0123456789"
  @async.with_timeout(20000, () => {
    @async.with_task_group() <| group => {
      let prior_server = @socket.TcpServer(@socket.Addr::parse("127.0.0.1:0"))
      defer prior_server.close()
      let client_tcp = @socket.Tcp::connect(prior_server.addr)
      defer client_tcp.close()
      let (server_tcp, _) = prior_server.accept()
      defer server_tcp.close()
      let client_channel = @core.DeviceChannel::new(a_key, b_key).unwrap()
      let server_channel = @core.DeviceChannel::new(b_key, a_key).unwrap()
      let client = UpgradeStream::new(
        client_tcp, client_channel, b"CLNT", b"SRVR",
      )
      let server = UpgradeStream::new(
        server_tcp, server_channel, b"SRVR", b"CLNT",
      )
      group.add_defer(() => client.close())
      group.add_defer(() => server.close())
      group.spawn_bg(no_wait=true, () => client.run())
      group.spawn_bg(no_wait=true, () => server.run())
      group.spawn_bg(no_wait=true, () => server.offer_lan_at("0.0.0.0:0"))
      @async.with_timeout(10000, () => {
        while !client.upgraded() || !server.upgraded() {
          @async.sleep(25)
        }
      })
      write_secure(
        client,
        client_channel,
        @core.offline_frame(5, 6, b"\x08\x01"),
      )
      assert_eq(
        read_secure(server, server_channel),
        @core.offline_frame(5, 6, b"\x08\x01"),
      )
      write_secure(
        server,
        server_channel,
        @core.offline_frame(5, 6, b"\x08\x00"),
      )
      assert_eq(
        read_secure(client, client_channel),
        @core.offline_frame(5, 6, b"\x08\x00"),
      )
    }
  })
}

///|
async test "failed LAN offer keeps the encrypted prior channel usable" {
  let a_key = b"0123456789abcdef0123456789abcdef"
  let b_key = b"abcdef0123456789abcdef0123456789"
  @async.with_timeout(15000, () => {
    @async.with_task_group() <| group => {
      let listener = @socket.TcpServer(@socket.Addr::parse("127.0.0.1:0"))
      defer listener.close()
      let prior = @socket.Tcp::connect(listener.addr)
      defer prior.close()
      let (peer, _) = listener.accept()
      defer peer.close()
      let local_channel = @core.DeviceChannel::new(a_key, b_key).unwrap()
      let peer_channel = @core.DeviceChannel::new(b_key, a_key).unwrap()
      let session = UpgradeStream::new(prior, local_channel, b"CLNT", b"SRVR")
      group.add_defer(() => session.close())
      group.spawn_bg(no_wait=true, () => session.run())
      let unavailable = @core.upgrade_lan_path([
        @core.UpgradeAddress::{ ip: b"\xc0\x00\x02\x01", port: 1, },
      ]).unwrap()
      write_secure(peer, peer_channel, unavailable)
      let reply = read_secure(peer, peer_channel)
      assert_true(@core.parse_upgrade_event(reply) is Ok(Failure))
      assert_false(session.upgraded())
      let message = @core.offline_frame(5, 6, b"\x08\x01")
      write_secure(peer, peer_channel, message)
      assert_eq(read_secure(session, local_channel), message)
      write_secure(session, local_channel, message)
      assert_eq(read_secure(peer, peer_channel), message)
    }
  })
}

///|
async test "encrypted payloads stay ordered while a LAN offer is negotiated" {
  if physical_ipv4_addresses().is_empty() {
    return
  }
  let a_key = b"0123456789abcdef0123456789abcdef"
  let b_key = b"abcdef0123456789abcdef0123456789"
  @async.with_timeout(30000, () => {
    @async.with_task_group() <| group => {
      let listener = @socket.TcpServer(@socket.Addr::parse("127.0.0.1:0"))
      defer listener.close()
      let client_tcp = @socket.Tcp::connect(listener.addr)
      defer client_tcp.close()
      let (server_tcp, _) = listener.accept()
      defer server_tcp.close()
      let client_channel = @core.DeviceChannel::new(a_key, b_key).unwrap()
      let server_channel = @core.DeviceChannel::new(b_key, a_key).unwrap()
      let client = UpgradeStream::new(
        client_tcp, client_channel, b"CLNT", b"SRVR",
      )
      let server = UpgradeStream::new(
        server_tcp, server_channel, b"SRVR", b"CLNT",
      )
      group.add_defer(() => client.close())
      group.add_defer(() => server.close())
      group.spawn_bg(no_wait=true, () => client.run())
      group.spawn_bg(no_wait=true, () => server.run())
      group.spawn_bg(no_wait=true, () => server.offer_lan_at("0.0.0.0:0"))
      let receiving = group.spawn(() => {
        for i = 0; i < 80; i = i + 1 {
          let expected = @core.offline_frame(
            5,
            6,
            Bytes::from_array([i.to_byte()]),
          )
          assert_eq(read_secure(server, server_channel), expected)
        }
      })
      for i = 0; i < 80; i = i + 1 {
        let message = @core.offline_frame(
          5,
          6,
          Bytes::from_array([i.to_byte()]),
        )
        write_secure(client, client_channel, message)
        @async.sleep(5)
      }
      receiving.wait()
      @async.with_timeout(10000, () => {
        while !client.upgraded() || !server.upgraded() {
          @async.sleep(25)
        }
      })
    }
  })
}

///|
test "Wi-Fi Direct peer names must resolve to one valid address" {
  let peers = [("Pixel", "02:11:22:33:44:55"), ("Other", "02:11:22:33:44:66")]
  assert_true(
    select_wifi_direct_peer(peers, "Pixel") is Ok(Some("02:11:22:33:44:55")),
  )
  assert_true(select_wifi_direct_peer(peers, "Unknown") is Ok(None))
  assert_true(
    select_wifi_direct_peer(peers + [("Pixel", "02:11:22:33:44:77")], "Pixel")
    is Err(_),
  )
  assert_true(
    select_wifi_direct_peer([("Pixel", "invalid")], "Pixel") is Ok(None),
  )
}

///|
test "direct Wi-Fi selection never takes a connected adapter" {
  assert_true(
    parse_available_direct_wifi_interface(
      "wlan0:wifi:connected\ntun0:tun:connected\n",
    )
    is None,
  )
  assert_true(
    parse_available_direct_wifi_interface(
      "wlan0:wifi:connected\nwlan1:wifi:disconnected\n",
    )
    is Some("wlan1"),
  )
  assert_true(
    parse_available_direct_wifi_interface(
      "wlan0:wifi:disconnected\nwlan1:wifi:disconnected\n",
    )
    is None,
  )
  assert_true(
    parse_available_direct_wifi_interface("p2p-dev:wifi-p2p:disconnected\n")
    is None,
  )
}

///|
async test "direct Wi-Fi connection creates and cleans an isolated profile" {
  if @env.get_env_var("OQS_FAKE_NM_TEST") != Some("1") {
    return
  }
  let frame = b"\x08\x01\x12\x3e\x08\x04\x2a\x3a\x08\x01\x12\x36\x08\x08\x32\x30\x0a\x0b\x44\x49\x52\x45\x43\x54\x2d\x74\x65\x73\x74\x12\x0c\x74\x65\x73\x74\x70\x61\x73\x73\x77\x6f\x72\x64\x18\xca\xd1\x02\x20\xec\x12\x2a\x0c\x31\x39\x32\x2e\x31\x36\x38\x2e\x34\x39\x2e\x31\x48\x01"
  let path = @core.parse_direct_upgrade_path(frame).unwrap()
  let connection = join_direct_wifi(path)
  guard connection is Some(value) else { fail("mock connection failed") }
  value.close()
}

///|
async test "failed direct Wi-Fi activation cleans its profile" {
  if @env.get_env_var("OQS_FAKE_NM_FAIL") != Some("1") {
    return
  }
  let frame = b"\x08\x01\x12\x3e\x08\x04\x2a\x3a\x08\x01\x12\x36\x08\x08\x32\x30\x0a\x0b\x44\x49\x52\x45\x43\x54\x2d\x74\x65\x73\x74\x12\x0c\x74\x65\x73\x74\x70\x61\x73\x73\x77\x6f\x72\x64\x18\xca\xd1\x02\x20\xec\x12\x2a\x0c\x31\x39\x32\x2e\x31\x36\x38\x2e\x34\x39\x2e\x31\x48\x01"
  let path = @core.parse_direct_upgrade_path(frame).unwrap()
  assert_true(join_direct_wifi(path) is None)
}

///|
fn direct_test_varint(out : Array[Byte], value : UInt64) -> Unit {
  let mut n = value
  while n >= 128UL {
    out.push(((n & 127UL) | 128UL).to_byte())
    n = n >> 7
  }
  out.push(n.to_byte())
}

///|
fn direct_test_number(out : Array[Byte], field : Int32, value : UInt64) -> Unit {
  direct_test_varint(out, (field * 8).to_uint64())
  direct_test_varint(out, value)
}

///|
fn direct_test_bytes(out : Array[Byte], field : Int32, value : Bytes) -> Unit {
  direct_test_varint(out, (field * 8 + 2).to_uint64())
  direct_test_varint(out, value.length().to_uint64())
  for b in value {
    out.push(b)
  }
}

///|
fn direct_test_offer(gateway : String, port : Int32) -> Bytes {
  let credentials : Array[Byte] = []
  direct_test_bytes(credentials, 1, b"DIRECT-test")
  direct_test_bytes(credentials, 2, b"testpassword")
  direct_test_number(credentials, 3, port.to_uint64())
  direct_test_number(credentials, 4, 2412UL)
  direct_test_bytes(credentials, 5, @utf8.encode(gateway))
  let path : Array[Byte] = []
  direct_test_number(path, 1, 8UL)
  direct_test_bytes(path, 6, Bytes::from_array(credentials))
  direct_test_number(path, 9, 1UL)
  let body : Array[Byte] = []
  direct_test_number(body, 1, 1UL)
  direct_test_bytes(body, 2, Bytes::from_array(path))
  @core.offline_frame(4, 5, Bytes::from_array(body))
}

///|
async test "direct Wi-Fi offer upgrades the encrypted session" {
  if @env.get_env_var("OQS_FAKE_NM_TEST") != Some("1") {
    return
  }
  let ips = physical_ipv4_addresses()
  if ips.is_empty() {
    return
  }
  let a_key = b"0123456789abcdef0123456789abcdef"
  let b_key = b"abcdef0123456789abcdef0123456789"
  @async.with_timeout(20000, () => {
    @async.with_task_group() <| group => {
      let prior_listener = @socket.TcpServer(@socket.Addr::parse("127.0.0.1:0"))
      defer prior_listener.close()
      let client_tcp = @socket.Tcp::connect(prior_listener.addr)
      defer client_tcp.close()
      let (server_tcp, _) = prior_listener.accept()
      defer server_tcp.close()
      let wifi_listener = @socket.TcpServer(@socket.Addr::parse("0.0.0.0:0"))
      defer wifi_listener.close()
      let client_channel = @core.DeviceChannel::new(a_key, b_key).unwrap()
      let server_channel = @core.DeviceChannel::new(b_key, a_key).unwrap()
      let client = UpgradeStream::new(
        client_tcp, client_channel, b"CLNT", b"SRVR",
      )
      let server = UpgradeStream::new(
        server_tcp, server_channel, b"SRVR", b"CLNT",
      )
      server.offering = true
      group.add_defer(() => client.close())
      group.add_defer(() => server.close())
      group.spawn_bg(no_wait=true, () => client.run())
      group.spawn_bg(no_wait=true, () => server.run())
      group.spawn_bg(no_wait=true, () => {
        let (socket, _) = wifi_listener.accept()
        let intro = read_frame(socket)
        assert_true(
          @core.parse_upgrade_event(intro) is Ok(Introduction(b"CLNT", false)),
        )
        write_frame(socket, @core.upgrade_event_frame(6))
        server.incoming.put(socket)
      })
      write_secure(
        server,
        server_channel,
        direct_test_offer(ips[0], wifi_listener.addr.port()),
      )
      @async.with_timeout(10000, () => {
        while !client.upgraded() || !server.upgraded() {
          @async.sleep(20)
        }
      })
      let msg = @core.offline_frame(5, 6, b"\x08\x01")
      write_secure(client, client_channel, msg)
      assert_eq(read_secure(server, server_channel), msg)
      write_secure(server, server_channel, msg)
      assert_eq(read_secure(client, client_channel), msg)

      let dir = @fs.tmpdir(prefix="oqs-direct-payload-")
      let input_path = "\{dir}/input"
      let output_path = "\{dir}/output"
      let reverse_path = "\{dir}/reverse"
      let bytes : Array[Byte] = []
      for i = 0; i < 70001; i = i + 1 {
        bytes.push((i % 251).to_byte())
      }
      let content = Bytes::from_array(bytes)
      @fs.write_file(input_path, content, create_mode=CreateNew)
      let output = @fs.create(output_path, allow_existing=false)
      let target = IncomingFile::new(
        101UL,
        content.length().to_uint64(),
        output,
      ).unwrap()
      let receiver = group.spawn(() => {
        receive_file_data(server, server_channel, [target])
      })
      let input = @fs.open(input_path, mode=ReadOnly)
      send_file_data(
        client,
        client_channel,
        input,
        101UL,
        content.length().to_uint64(),
        chunk_size=65536,
      )
      input.close()
      receiver.wait()
      output.close()
      await_file_receipts(client, client_channel, [101UL])
      assert_eq(@fs.read_file(output_path).binary(), content)

      let reverse_output = @fs.create(reverse_path, allow_existing=false)
      let reverse_target = IncomingFile::new(
        102UL,
        content.length().to_uint64(),
        reverse_output,
      ).unwrap()
      let reverse_receiver = group.spawn(() => {
        receive_file_data(client, client_channel, [reverse_target])
      })
      let reverse_input = @fs.open(input_path, mode=ReadOnly)
      send_file_data(
        server,
        server_channel,
        reverse_input,
        102UL,
        content.length().to_uint64(),
        chunk_size=65536,
      )
      reverse_input.close()
      reverse_receiver.wait()
      reverse_output.close()
      await_file_receipts(server, server_channel, [102UL])
      assert_eq(@fs.read_file(reverse_path).binary(), content)
      @fs.remove(input_path)
      @fs.remove(output_path)
      @fs.remove(reverse_path)
      @fs.rmdir(dir)
    }
  })
}

///|
async test "cancelled Wi-Fi Direct activation cleans its profile" {
  if @env.get_env_var("OQS_FAKE_NM_CANCEL") != Some("1") {
    return
  }
  let frame = b"\x08\x01\x12\x3e\x08\x04\x2a\x3a\x08\x01\x12\x36\x08\x08\x32\x30\x0a\x0b\x44\x49\x52\x45\x43\x54\x2d\x74\x65\x73\x74\x12\x0c\x74\x65\x73\x74\x70\x61\x73\x73\x77\x6f\x72\x64\x18\xca\xd1\x02\x20\xec\x12\x2a\x0c\x31\x39\x32\x2e\x31\x36\x38\x2e\x34\x39\x2e\x31\x48\x01"
  let path = @core.parse_direct_upgrade_path(frame).unwrap()
  let result = @async.with_timeout_opt(500, () => join_direct_wifi(path))
  assert_true(result is None)
}

///|
async test "a direct role request suppresses conflicting LAN offers" {
  let a_key = b"0123456789abcdef0123456789abcdef"
  let b_key = b"abcdef0123456789abcdef0123456789"
  @async.with_timeout(5000, () => {
    @async.with_task_group() <| group => {
      let listener = @socket.TcpServer(@socket.Addr::parse("127.0.0.1:0"))
      defer listener.close()
      let local = @socket.Tcp::connect(listener.addr)
      defer local.close()
      let (peer, _) = listener.accept()
      defer peer.close()
      let local_channel = @core.DeviceChannel::new(a_key, b_key).unwrap()
      let peer_channel = @core.DeviceChannel::new(b_key, a_key).unwrap()
      let session = UpgradeStream::new(
        local,
        local_channel,
        b"CLNT",
        b"SRVR",
        allow_offer=true,
      )
      group.add_defer(() => session.close())
      group.spawn_bg(no_wait=true, () => session.run())
      session.request_direct()
      let request = read_secure(peer, peer_channel)
      assert_true(@core.parse_upgrade_event(request) is Ok(Other(7)))
      write_secure(peer, peer_channel, @core.upgrade_retry(false))
      @async.sleep(100)
      assert_true(session.direct_pending)
      assert_true(session.pending_lan)
      assert_false(session.offer_started)
      write_secure(peer, peer_channel, @core.upgrade_event_frame(5))
      @async.sleep(100)
      assert_false(session.direct_pending)
    }
  })
}

///|
async test "unanswered Wi-Fi Direct role requests expire safely" {
  let a_key = b"0123456789abcdef0123456789abcdef"
  let b_key = b"abcdef0123456789abcdef0123456789"
  @async.with_timeout(5000, () => {
    @async.with_task_group() <| group => {
      let listener = @socket.TcpServer(@socket.Addr::parse("127.0.0.1:0"))
      defer listener.close()
      let local = @socket.Tcp::connect(listener.addr)
      defer local.close()
      let (peer, _) = listener.accept()
      defer peer.close()
      let channel = @core.DeviceChannel::new(a_key, b_key).unwrap()
      let peer_channel = @core.DeviceChannel::new(b_key, a_key).unwrap()
      let session = UpgradeStream::new(local, channel, b"CLNT", b"SRVR")
      group.add_defer(() => session.close())
      group.spawn_bg(no_wait=true, () => session.run())
      session.request_direct()
      ignore(read_secure(peer, peer_channel))
      session.direct_request_timeout(timeout_ms=10)
      assert_false(session.direct_pending)
      let payload = @core.offline_frame(5, 6, b"\x08\x01")
      write_secure(peer, peer_channel, payload)
      assert_eq(read_secure(session, channel), payload)
    }
  })
}

///|
test "Wi-Fi Direct gateway must route through its own interface" {
  assert_true(
    route_uses_device("192.168.49.1 dev wlan1 src 192.168.49.2\n", "wlan1"),
  )
  assert_false(
    route_uses_device("192.168.49.1 via 192.168.11.1 dev wlan0\n", "wlan1"),
  )
  assert_false(route_uses_device("unreachable 192.168.49.1\n", "wlan1"))
  assert_false(route_uses_device("192.168.49.1 dev wlan10\n", "wlan1"))
}

///|
async test "direct Wi-Fi refuses a gateway routed via another adapter" {
  if @env.get_env_var("OQS_FAKE_BAD_ROUTE") != Some("1") {
    return
  }
  let a_key = b"0123456789abcdef0123456789abcdef"
  let b_key = b"abcdef0123456789abcdef0123456789"
  @async.with_timeout(10000, () => {
    @async.with_task_group() <| group => {
      let listener = @socket.TcpServer(@socket.Addr::parse("127.0.0.1:0"))
      defer listener.close()
      let local = @socket.Tcp::connect(listener.addr)
      defer local.close()
      let (peer, _) = listener.accept()
      defer peer.close()
      let channel = @core.DeviceChannel::new(a_key, b_key).unwrap()
      let peer_channel = @core.DeviceChannel::new(b_key, a_key).unwrap()
      let session = UpgradeStream::new(local, channel, b"CLNT", b"SRVR")
      group.add_defer(() => session.close())
      group.spawn_bg(no_wait=true, () => session.run())
      write_secure(peer, peer_channel, direct_test_offer("192.168.49.1", 12345))
      assert_true(
        @core.parse_upgrade_event(read_secure(peer, peer_channel))
        is Ok(Failure),
      )
      assert_false(session.upgraded())
      let msg = @core.offline_frame(5, 6, b"\x08\x01")
      write_secure(peer, peer_channel, msg)
      assert_eq(read_secure(session, channel), msg)
    }
  })
}

///|
async test "Wi-Fi Direct SIGTERM cleanup probe" {
  if @env.get_env_var("OQS_FAKE_NM_SIGNAL") != Some("1") {
    return
  }
  let frame = b"\x08\x01\x12\x3e\x08\x04\x2a\x3a\x08\x01\x12\x36\x08\x08\x32\x30\x0a\x0b\x44\x49\x52\x45\x43\x54\x2d\x74\x65\x73\x74\x12\x0c\x74\x65\x73\x74\x70\x61\x73\x73\x77\x6f\x72\x64\x18\xca\xd1\x02\x20\xec\x12\x2a\x0c\x31\x39\x32\x2e\x31\x36\x38\x2e\x34\x39\x2e\x31\x48\x01"
  let path = @core.parse_direct_upgrade_path(frame).unwrap()
  ignore(join_direct_wifi(path))
}
