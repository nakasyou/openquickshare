///|
/// UKEY2 establishes keys but does not authenticate the peer by itself.
/// The caller must verify the confirmation PIN or a trusted peer certificate.
pub struct Exchange {
  channel : @core.DeviceChannel
  auth_secret : Bytes
}

///|
pub fn Exchange::channel(self : Exchange) -> @core.DeviceChannel {
  self.channel
}

///|
pub fn Exchange::auth_secret(self : Exchange) -> Bytes {
  self.auth_secret
}

///|
/// Run only the UKEY2 portion of a Nearby initiator handshake.
pub async fn exchange_initiator(conn : &FrameStream) -> Exchange {
  let state = match @core.ukey_initiator_new() {
    Ok(v) => v
    Err(e) => raise TransportError(e)
  }
  let client_init = state.initial_message()
  write_frame(conn, client_init)
  let server_init = read_frame(conn)
  let (finish, secret, auth_secret) = match state.finish_exchange(server_init) {
    Ok(v) => v
    Err(e) => raise TransportError(e)
  }
  write_frame(conn, finish)
  let (client, server) = @core.directional_keys(
    secret, client_init, server_init,
  )
  let channel = match @core.DeviceChannel::new(client, server) {
    Ok(v) => v
    Err(e) => raise TransportError(e)
  }
  { channel, auth_secret, }
}

///|
/// Run only the UKEY2 portion of a Nearby responder handshake.
pub async fn exchange_responder(conn : &FrameStream) -> Exchange {
  let t_ci = @env.now()
  println("[UKEY2] Waiting for ClientInit frame...")
  let client_init = read_frame(conn)
  println(
    "[UKEY2] Received ClientInit (\{client_init.length()} bytes, \{@env.now() - t_ci}ms)",
  )
  let t_si_gen = @env.now()
  let state = match @core.ukey_responder_new(client_init) {
    Ok(v) => v
    Err(e) => raise TransportError(e)
  }
  let server_init = state.initial_message()
  println(
    "[UKEY2] Sending ServerInit (\{server_init.length()} bytes, gen=\{@env.now() - t_si_gen}ms)...",
  )
  let t_si_wr = @env.now()
  write_frame(conn, server_init)
  println("[UKEY2] Sent ServerInit (\{@env.now() - t_si_wr}ms)")
  let t_cf = @env.now()
  println("[UKEY2] Waiting for ClientFinish frame...")
  let finish = read_frame(conn)
  println(
    "[UKEY2] Received ClientFinish (\{finish.length()} bytes, \{@env.now() - t_cf}ms)",
  )
  let t_key = @env.now()
  let (secret, auth_secret) = match state.finish_exchange(finish) {
    Ok(v) => v
    Err(e) => raise TransportError(e)
  }
  let (client, server) = @core.directional_keys(
    secret, client_init, server_init,
  )
  let channel = match @core.DeviceChannel::new(server, client) {
    Ok(v) => v
    Err(e) => raise TransportError(e)
  }
  println("[UKEY2] Derived session keys (\{@env.now() - t_key}ms)")
  { channel, auth_secret, }
}
