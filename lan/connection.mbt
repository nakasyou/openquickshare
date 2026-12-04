///|
/// Establish a Nearby connection after supplying a serialized connection request.
/// Peer identity must still be verified before transferring private data.
pub async fn connect_initiator(
  conn : &FrameStream,
  request : Bytes,
) -> Exchange {
  let (kind, _) = match @core.parse_offline_frame(request) {
    Ok(v) => v
    Err(e) => raise TransportError(e)
  }
  if kind != 1 {
    raise TransportError("expected connection request")
  }
  write_frame(conn, request)
  let exchange = exchange_initiator(conn)
  let response = read_frame(conn)
  let accepted = match @core.connection_response_accepted(response) {
    Ok(v) => v
    Err(e) => raise TransportError(e)
  }
  if !accepted {
    raise TransportError("peer rejected connection")
  }
  match @core.connection_response_safe_disconnect_version(response) {
    Ok(Some(version)) =>
      println(
        "[Connection] Peer advertises safe-disconnect version \{version}; local support is disabled",
      )
    _ => ()
  }
  write_frame(conn, @core.connection_accept())
  exchange
}

///|
/// Accept a Nearby connection and return its request and UKEY2 exchange.
pub async fn connect_responder(conn : &FrameStream) -> (Bytes, Exchange) {
  let t_req = @env.now()
  println("[Connection] Waiting for ConnectionRequest frame...")
  let request = read_frame(conn)
  println(
    "[Connection] Received ConnectionRequest (\{request.length()} bytes, \{@env.now() - t_req}ms)",
  )
  let (kind, _) = match @core.parse_offline_frame(request) {
    Ok(v) => v
    Err(e) => raise TransportError(e)
  }
  if kind != 1 {
    raise TransportError("expected connection request")
  }
  let exchange = exchange_responder(conn)
  let t_acc = @env.now()
  println("[Connection] Sending ConnectionResponse (accept)...")
  write_frame(conn, @core.connection_accept())
  println("[Connection] Sent ConnectionResponse (\{@env.now() - t_acc}ms)")
  let t_resp = @env.now()
  println("[Connection] Waiting for peer ConnectionResponse...")
  let response = read_frame(conn)
  println(
    "[Connection] Received peer ConnectionResponse (\{response.length()} bytes, \{@env.now() - t_resp}ms)",
  )
  let accepted = match @core.connection_response_accepted(response) {
    Ok(v) => v
    Err(e) => raise TransportError(e)
  }
  if !accepted {
    raise TransportError("peer rejected connection")
  }
  match @core.connection_response_safe_disconnect_version(response) {
    Ok(Some(version)) =>
      println(
        "[Connection] Peer advertises safe-disconnect version \{version}; local support is disabled",
      )
    _ => ()
  }
  (request, exchange)
}
