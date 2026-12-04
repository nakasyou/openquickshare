///|
/// Exchange unauthenticated paired-key placeholders as the sending party.
/// This does not authenticate the peer: compare the returned PIN on both devices
/// and obtain explicit user confirmation before sending private data.
pub async fn negotiate_manual_initiator(
  conn : &FrameStream,
  exchange : Exchange,
) -> Int32 {
  let channel = exchange.channel()
  let remote = receive_share(conn, channel)
  match @core.parse_sharing_paired_key(remote) {
    Ok(_) => ()
    Err(e) => raise TransportError(e)
  }
  let signature = @seed.bytes(72, @random.source) catch {
    _ => raise TransportError("secure random generation failed")
  }
  let secret_id = @seed.bytes(6, @random.source) catch {
    _ => raise TransportError("secure random generation failed")
  }
  send_share(
    conn,
    channel,
    @core.sharing_paired_key(signature, secret_id, None),
  )
  let result = match @core.sharing_paired_result(3) {
    Ok(v) => v
    Err(e) => raise TransportError(e)
  }
  send_share(conn, channel, result)
  let peer_result = receive_share(conn, channel)
  let status = match @core.parse_sharing_paired_result(peer_result) {
    Ok(v) => v
    Err(e) => raise TransportError(e)
  }
  if status == 2 {
    raise TransportError("peer rejected authentication")
  }
  match @core.confirmation_pin(exchange.auth_secret()) {
    Some(pin) => pin
    None => raise TransportError("invalid authentication secret")
  }
}

///|
/// Exchange unauthenticated paired-key placeholders as the receiving party.
/// This does not authenticate the peer: compare the returned PIN on both devices
/// and obtain explicit user confirmation before accepting private data.
pub async fn negotiate_manual_responder(
  conn : &FrameStream,
  exchange : Exchange,
) -> Int32 {
  let channel = exchange.channel()
  let signature = @seed.bytes(72, @random.source) catch {
    _ => raise TransportError("secure random generation failed")
  }
  let secret_id = @seed.bytes(6, @random.source) catch {
    _ => raise TransportError("secure random generation failed")
  }
  send_share(
    conn,
    channel,
    @core.sharing_paired_key(signature, secret_id, None),
  )
  let remote = receive_share(conn, channel)
  match @core.parse_sharing_paired_key(remote) {
    Ok(_) => ()
    Err(e) => raise TransportError(e)
  }
  let result = match @core.sharing_paired_result(3) {
    Ok(v) => v
    Err(e) => raise TransportError(e)
  }
  send_share(conn, channel, result)
  let peer_result = receive_share(conn, channel)
  let status = match @core.parse_sharing_paired_result(peer_result) {
    Ok(v) => v
    Err(e) => raise TransportError(e)
  }
  if status == 2 {
    raise TransportError("peer rejected authentication")
  }
  match @core.confirmation_pin(exchange.auth_secret()) {
    Some(pin) => pin
    None => raise TransportError("invalid authentication secret")
  }
}

///|
/// Authenticate a receiver that scanned this session's QR code.
/// The receiver MAC authenticates the peer. A certificate verification result of
/// UNABLE is permitted; a FAIL result is rejected.
pub async fn negotiate_qr_initiator(
  conn : &FrameStream,
  exchange : Exchange,
  identity : @core.QrIdentity,
) -> Unit {
  let channel = exchange.channel()
  let remote = receive_share(conn, channel)
  let (_, _, qr_data) = match @core.parse_sharing_paired_key(remote) {
    Ok(v) => v
    Err(e) => raise TransportError(e)
  }
  guard qr_data is Some(mac) &&
    identity.verify_receiver(exchange.auth_secret(), mac) else {
    raise TransportError("receiver QR authentication failed")
  }
  let proof = match identity.sign_handshake(exchange.auth_secret()) {
    Ok(v) => v
    Err(e) => raise TransportError(e)
  }
  let signature = @seed.bytes(72, @random.source) catch {
    _ => raise TransportError("secure random generation failed")
  }
  let secret_id = @seed.bytes(6, @random.source) catch {
    _ => raise TransportError("secure random generation failed")
  }
  send_share(
    conn,
    channel,
    @core.sharing_paired_key(signature, secret_id, Some(proof)),
  )
  let result = match @core.sharing_paired_result(1) {
    Ok(v) => v
    Err(e) => raise TransportError(e)
  }
  send_share(conn, channel, result)
  let peer_result = receive_share(conn, channel)
  let status = match @core.parse_sharing_paired_result(peer_result) {
    Ok(v) => v
    Err(e) => raise TransportError(e)
  }
  if status == 2 {
    raise TransportError("receiver rejected QR authentication")
  }
}
