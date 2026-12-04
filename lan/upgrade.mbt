///|
/// An encrypted BLE session that can replace its underlying transport with TCP.
/// A single pump owns all reads; outbound messages and transition markers share
/// one lock so UKEY2 sequence numbers remain ordered across both transports.
pub struct UpgradeStream {
  prior : &FrameStream
  channel : @core.DeviceChannel
  local_endpoint : Bytes
  remote_endpoint : Bytes
  queue : @aqueue.Queue[Bytes]
  incoming : @aqueue.Queue[@socket.Tcp]
  send_lock : @async.Mutex
  mut tcp : @socket.Tcp?
  mut direct_plaintext : Bool
  mut offering : Bool
  mut direct_pending : Bool
  mut direct_connecting : Bool
  mut pending_lan : Bool
  mut offer_started : Bool
  allow_offer : Bool
  mut failed : Bool
}

///|
pub fn UpgradeStream::new(
  prior : &FrameStream,
  channel : @core.DeviceChannel,
  local_endpoint : Bytes,
  remote_endpoint : Bytes,
  allow_offer~ : Bool = false,
) -> UpgradeStream {
  {
    prior,
    channel,
    local_endpoint,
    remote_endpoint,
    queue: @aqueue.Queue(kind=Blocking(64)),
    incoming: @aqueue.Queue(kind=Blocking(1)),
    send_lock: @async.Mutex(),
    tcp: None,
    direct_plaintext: false,
    offering: false,
    direct_pending: false,
    direct_connecting: false,
    pending_lan: false,
    offer_started: false,
    allow_offer,
    failed: false,
  }
}

///|
fn address_text(addr : @core.UpgradeAddress) -> String {
  if addr.ip.length() == 4 {
    return "\{addr.ip[0].to_int()}.\{addr.ip[1].to_int()}.\{addr.ip[2].to_int()}.\{addr.ip[3].to_int()}:\{addr.port}"
  }
  let groups : Array[String] = []
  for i = 0; i < 16; i = i + 2 {
    groups.push(
      (addr.ip[i].to_int() * 256 + addr.ip[i + 1].to_int()).to_string(radix=16),
    )
  }
  "[\{groups.join(":")}]:\{addr.port}"
}

///|
async fn UpgradeStream::connect_path(
  self : UpgradeStream,
  path : @core.UpgradePath,
  disable_encryption~ : Bool = false,
) -> @socket.Tcp? {
  for address in path.addresses {
    let tcp = @async.with_timeout_opt(5000, () => {
      @socket.Tcp::connect(@socket.Addr::parse(address_text(address)))
    }) catch {
      err if @async.is_being_cancelled() => raise err
      _ => None
    }
    if tcp is Some(conn) {
      let success = @async.with_timeout_opt(5000, () => {
        write_frame(
          conn,
          @core.upgrade_introduction(self.local_endpoint, disable_encryption~),
        )
        if path.introduction_ack {
          let frame = read_frame(conn)
          if !(@core.parse_upgrade_event(frame) is Ok(IntroductionAck)) {
            raise TransportError(
              "invalid LAN upgrade introduction acknowledgement",
            )
          }
        }
      }) catch {
        err if @async.is_being_cancelled() => {
          conn.close()
          raise err
        }
        _ => None
      }
      if success is Some(_) {
        return Some(conn)
      }
      conn.close()
    }
  }
  None
}

///|
/// Join only a private peer-hosted group; never dial arbitrary offered hosts.
async fn UpgradeStream::connect_direct(
  self : UpgradeStream,
  direct : @core.DirectUpgradePath,
  group : @async.TaskGroup[Unit],
) -> Bool {
  let raw = ipv4_bytes(direct.gateway())
  guard raw is Some(ip) &&
    (
      ip[0] == b'\x0a' ||
      (ip[0] == b'\xc0' && ip[1] == b'\xa8') ||
      (ip[0] == b'\xac' && ip[1].to_int() >= 16 && ip[1].to_int() <= 31)
    ) else {
    return false
  }
  let network = join_direct_wifi(direct) catch {
    err if @async.is_being_cancelled() => raise err
    _ => None
  }
  guard network is Some(connection) else { return false }
  group.add_defer(() => @async.protect_from_cancel(() => connection.close()))
  if !connection.routes_to(direct.gateway()) {
    println("[Bandwidth upgrade] Peer route does not use the Direct adapter")
    @async.protect_from_cancel(() => connection.close())
    return false
  }
  let path : @core.UpgradePath = {
    addresses: [{ ip, port: direct.port(), }],
    introduction_ack: direct.introduction_ack(),
  }
  let disable_encryption = direct.disable_encryption()
  let tcp = self.connect_path(path, disable_encryption~)
  guard tcp is Some(socket) else {
    @async.protect_from_cancel(() => connection.close())
    return false
  }
  errdefer socket.close()
  self.finish_transition(
    socket,
    false,
    medium="Wi-Fi Direct",
    disable_encryption~,
  )
  true
}

///|
/// After a TCP introduction, both sides terminate the old encrypted channel in
/// order before allowing any writes on the new channel. Caller owns tcp on error.
async fn UpgradeStream::finish_transition(
  self : UpgradeStream,
  tcp : @socket.Tcp,
  last_already_read : Bool,
  medium~ : String = "Wi-Fi LAN",
  disable_encryption~ : Bool = false,
) -> Unit {
  let t_tr = @env.now()
  println(
    "[Bandwidth upgrade] Starting channel transition to \{medium} (last_already_read=\{last_already_read}), acquiring send_lock...",
  )
  self.send_lock.acquire()
  defer self.send_lock.release()
  println(
    "[Bandwidth upgrade] Acquired send_lock (\{@env.now() - t_tr}ms); sending LastWrite over BLE...",
  )
  write_secure_direct(self.prior, self.channel, @core.upgrade_event_frame(2))
  let mut last = last_already_read
  let mut safe = false
  if last {
    println("[Bandwidth upgrade] Sending SafeToClose over BLE...")
    write_secure_direct(self.prior, self.channel, @core.upgrade_event_frame(3))
  }
  while !last || !safe {
    let t_ev = @env.now()
    println(
      "[Bandwidth upgrade] Waiting for BLE transition frame (last=\{last}, safe=\{safe})...",
    )
    let frame = @async.with_timeout(30000, () => {
      read_secure_direct(self.prior, self.channel)
    })
    let kind = match @core.parse_offline_frame(frame) {
      Ok((value, _)) => value
      Err(e) => raise TransportError(e)
    }
    if kind != 4 {
      println(
        "[Bandwidth upgrade] Queued non-upgrade frame kind=\{kind} (\{frame.length()} bytes, \{@env.now() - t_ev}ms) during transition",
      )
      if !self.queue.try_put(frame) {
        raise TransportError("upgrade receive queue full")
      }
      continue
    }
    let event = match @core.parse_upgrade_event(frame) {
      Ok(value) => value
      Err(e) => raise TransportError(e)
    }
    match event {
      LastWrite => {
        if last {
          raise TransportError("duplicate upgrade last-write")
        }
        last = true
        println(
          "[Bandwidth upgrade] Received LastWrite (\{@env.now() - t_ev}ms); sending SafeToClose over BLE...",
        )
        write_secure_direct(
          self.prior,
          self.channel,
          @core.upgrade_event_frame(3),
        )
      }
      SafeToClose => {
        if !last || safe {
          raise TransportError("unexpected upgrade safe-to-close")
        }
        safe = true
        println(
          "[Bandwidth upgrade] Received SafeToClose (\{@env.now() - t_ev}ms)",
        )
      }
      _ =>
        raise TransportError(
          "unexpected upgrade negotiation during channel switch",
        )
    }
  }
  // Nearby pauses the upgraded channel until it drains the prior channel.
  // Keep the optional disconnect exchange outside the shared crypto sequence.
  let _ = @async.with_timeout_opt(2000, () => {
    // DISCONNECTION with request_safe_to_disconnect and ack both false.
    write_frame(self.prior, @core.offline_frame(6, 7, b"\x08\x00\x10\x00"))
    ignore(read_frame(self.prior))
  }) catch {
    err if @async.is_being_cancelled() => raise err
    _ => None
  }
  self.direct_plaintext = disable_encryption
  self.tcp = Some(tcp)
  if disable_encryption {
    println(
      "[Bandwidth upgrade] Using Wi-Fi Direct link encryption for upgraded frames",
    )
  }
  println(
    "[Bandwidth upgrade] Switched from BLE to \{medium} (transition=\{@env.now() - t_tr}ms)",
  )
}

///|
/// Ask the peer to host Wi-Fi Direct while suppressing competing LAN offers.
pub async fn UpgradeStream::request_direct(self : UpgradeStream) -> Unit {
  if self.tcp is Some(_) || self.offering || self.direct_pending {
    return
  }
  self.direct_pending = true
  write_secure(self, self.channel, @core.upgrade_direct_request()) catch {
    err => {
      self.direct_pending = false
      raise err
    }
  }
}

///|
/// Resume normal discovery if the peer never answers a Direct role request.
pub async fn UpgradeStream::direct_request_timeout(
  self : UpgradeStream,
  timeout_ms~ : Int32 = 15000,
) -> Unit {
  @async.sleep(timeout_ms)
  if !self.direct_pending || self.direct_connecting || self.tcp is Some(_) {
    return
  }
  self.direct_pending = false
  println("[Bandwidth upgrade] Wi-Fi Direct request timed out")
  if self.pending_lan && self.allow_offer {
    self.pending_lan = false
    self.offer_lan()
  }
}

///|
fn UpgradeStream::offer_deferred_lan(
  self : UpgradeStream,
  group : @async.TaskGroup[Unit],
) -> Unit {
  if !self.pending_lan || !self.allow_offer {
    return
  }
  self.pending_lan = false
  group.spawn_bg(no_wait=true, () => {
    @async.sleep(1000)
    if !self.direct_pending && self.tcp is None {
      self.offer_lan()
    }
  })
}

///|
/// Continuously read authenticated frames and handle upgrade control messages.
/// Run this as a background task for the lifetime of the session.
pub async fn UpgradeStream::run(self : UpgradeStream) -> Unit {
  (@async.with_task_group() <| group => { self.run_impl(group) }) catch {
    err if @async.is_being_cancelled() => raise err
    err => {
      self.failed = true
      self.queue.close(error=err)
    }
  }
}

///|
async fn UpgradeStream::run_impl(
  self : UpgradeStream,
  group : @async.TaskGroup[Unit],
) -> Unit {
  for ;; {
    let frame = match self.tcp {
      Some(tcp) =>
        if self.direct_plaintext {
          read_frame(tcp)
        } else {
          read_secure_direct(tcp, self.channel)
        }
      None => read_secure_direct(self.prior, self.channel)
    }
    let kind = match @core.parse_offline_frame(frame) {
      Ok((value, _)) => value
      Err(e) => raise TransportError(e)
    }
    if kind == 12 {
      let (request, supports_lan) = match @core.parse_upgrade_retry(frame) {
        Ok(v) => v
        Err(e) => raise TransportError(e)
      }
      if request {
        write_secure(self, self.channel, @core.upgrade_retry(false))
      }
      if supports_lan &&
        self.allow_offer &&
        !self.offer_started &&
        self.tcp is None {
        println("[Bandwidth upgrade] Peer retry advertised Wi-Fi LAN")
        if self.direct_pending {
          self.pending_lan = true
        } else {
          group.spawn_bg(no_wait=true, () => self.offer_lan())
        }
      }
      continue
    }
    if kind != 4 {
      self.queue.put(frame)
      continue
    }
    let event = match @core.parse_upgrade_event(frame) {
      Ok(value) => value
      Err(e) => raise TransportError(e)
    }
    match event {
      PathAvailable(path) if self.tcp is None && !self.offering => {
        self.direct_pending = false
        self.pending_lan = false
        println("[Bandwidth upgrade] Peer offered Wi-Fi LAN")
        match self.connect_path(path) {
          Some(tcp) => {
            errdefer tcp.close()
            self.finish_transition(tcp, false)
          }
          None => {
            println("[Bandwidth upgrade] LAN unavailable; continuing over BLE")
            self.send_lock.acquire()
            defer self.send_lock.release()
            let failure = match @core.upgrade_failure(frame) {
              Ok(value) => value
              Err(e) => raise TransportError(e)
            }
            write_secure_direct(self.prior, self.channel, failure)
          }
        }
      }
      LastWrite if self.offering && self.tcp is None => {
        let t_in = @env.now()
        println(
          "[Bandwidth upgrade] Received LastWrite over BLE; waiting for incoming TCP socket...",
        )
        let tcp = @async.with_timeout(10000, () => self.incoming.get())
        println(
          "[Bandwidth upgrade] Incoming TCP socket ready (\{@env.now() - t_in}ms)",
        )
        errdefer tcp.close()
        self.finish_transition(tcp, true)
      }
      Other(1) => {
        let mut upgraded = false
        if self.tcp is None && !self.offering {
          match @core.parse_direct_upgrade_path(frame) {
            Ok(direct) => {
              self.direct_connecting = true
              println("[Bandwidth upgrade] Peer offered Wi-Fi Direct")
              upgraded = self.connect_direct(direct, group)
              self.direct_connecting = false
            }
            Err(_) => ()
          }
        }
        self.direct_pending = false
        if !upgraded {
          println(
            "[Bandwidth upgrade] Wi-Fi Direct unavailable; continuing over BLE",
          )
          let failure = match @core.upgrade_failure(frame) {
            Ok(value) => value
            Err(e) => raise TransportError(e)
          }
          self.send_lock.acquire()
          defer self.send_lock.release()
          write_secure_direct(self.prior, self.channel, failure)
          self.offer_deferred_lan(group)
        }
      }
      Failure => {
        self.direct_pending = false
        println(
          "[Bandwidth upgrade] Peer declined upgrade; continuing over BLE",
        )
        self.offer_deferred_lan(group)
      }
      _ => println("[Bandwidth upgrade] Ignoring unsupported negotiation event")
    }
  }
}

///|
/// Advertiser side: offer a LAN listener once the BLE connection is accepted.
/// Run separately from the read pump, and cancel it when the session ends.
pub async fn UpgradeStream::offer_lan(self : UpgradeStream) -> Unit {
  if self.offer_started || self.direct_pending || self.tcp is Some(_) {
    return
  }
  self.offer_started = true
  let bind_address = @env.get_env_var("OQS_UPGRADE_LISTEN").unwrap_or(
    "0.0.0.0:9301",
  )
  self.offer_lan_at(bind_address) catch {
    err if @async.is_being_cancelled() => raise err
    err => {
      self.offering = false
      self.offer_started = false
      println("[Bandwidth upgrade] Could not offer LAN; using BLE: \{err}")
    }
  }
}

///|
async fn UpgradeStream::offer_lan_at(
  self : UpgradeStream,
  bind_address : String,
) -> Unit {
  let t_ips = @env.now()
  let ips = physical_ipv4_addresses() catch {
    err if @async.is_being_cancelled() => raise err
    _ => []
  }
  if ips.is_empty() {
    self.offer_started = false
    println("[Bandwidth upgrade] No physical LAN address; using BLE")
    return
  }
  println(
    "[Bandwidth upgrade] Found \{ips.length()} LAN IP(s) (\{@env.now() - t_ips}ms); binding \{bind_address}...",
  )
  let server = @socket.TcpServer(
    @socket.Addr::parse(bind_address),
    reuse_addr=true,
  ) catch {
    err if @async.is_being_cancelled() => raise err
    _ => {
      self.offer_started = false
      println("[Bandwidth upgrade] LAN listener unavailable; using BLE")
      return
    }
  }
  defer server.close()
  let addresses : Array[@core.UpgradeAddress] = []
  for ip in ips {
    if ipv4_bytes(ip) is Some(raw) {
      addresses.push({ ip: raw, port: server.addr.port(), })
    }
  }
  let offer = match @core.upgrade_lan_path(addresses) {
    Ok(v) => v
    Err(_) => return
  }
  self.offering = true
  let t_send = @env.now()
  self.send_lock.acquire()
  write_secure_direct(self.prior, self.channel, offer) catch {
    err => {
      self.send_lock.release()
      raise err
    }
  }
  self.send_lock.release()
  println(
    "[Bandwidth upgrade] Offering Wi-Fi LAN (sent offer in \{@env.now() - t_send}ms); waiting for peer TCP connect...",
  )
  let t_acc = @env.now()
  let accepted = @async.with_timeout_opt(15000, () => server.accept())
  guard accepted is Some((tcp, _)) else {
    self.offering = false
    self.offer_started = false
    println("[Bandwidth upgrade] LAN connection timed out; continuing over BLE")
    return
  }
  println(
    "[Bandwidth upgrade] Peer connected over TCP (\{@env.now() - t_acc}ms); waiting for LAN introduction...",
  )
  let t_intro = @env.now()
  let intro = @async.with_timeout_opt(5000, () => read_frame(tcp)) catch {
    err if @async.is_being_cancelled() => {
      tcp.close()
      raise err
    }
    _ => None
  }
  guard intro is Some(frame) &&
    @core.parse_upgrade_event(frame) is Ok(Introduction(endpoint, _)) &&
    endpoint == self.remote_endpoint else {
    tcp.close()
    self.offering = false
    println("[Bandwidth upgrade] Invalid LAN introduction; continuing over BLE")
    return
  }
  println(
    "[Bandwidth upgrade] Received LAN introduction (\{@env.now() - t_intro}ms); sending IntroductionAck...",
  )
  write_frame(tcp, @core.upgrade_event_frame(6))
  self.incoming.put(tcp)
}

///|
pub fn UpgradeStream::close(self : UpgradeStream) -> Unit {
  if self.tcp is Some(tcp) {
    tcp.close()
  }
  self.queue.close()
  self.incoming.close()
}

///|
pub impl FrameStream for UpgradeStream with fn recv_frame(_self) {
  raise TransportError("raw reads are not available on an upgraded session")
}

///|
pub impl FrameStream for UpgradeStream with fn send_frame(_self, _data) {
  raise TransportError("raw writes are not available on an upgraded session")
}

///|
pub impl FrameStream for UpgradeStream with fn recv_secure(self, _channel) {
  self.queue.get()
}

///|
pub impl FrameStream for UpgradeStream with fn send_secure(self, _channel, data) {
  self.send_lock.acquire()
  defer self.send_lock.release()
  if self.failed {
    raise TransportError("peer disconnected")
  }
  match self.tcp {
    Some(tcp) =>
      if self.direct_plaintext {
        write_frame(tcp, data)
      } else {
        write_secure_direct(tcp, self.channel, data)
      }
    None => write_secure_direct(self.prior, self.channel, data)
  }
}

///|
pub fn UpgradeStream::upgraded(self : UpgradeStream) -> Bool {
  self.tcp is Some(_)
}
