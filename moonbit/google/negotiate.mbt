///|
/// Distinguish a verified certificate signature from mutual same-account proof.
pub(all) struct PeerVerification {
  self_share : Bool
  signature_verified : Bool
}

///|
/// Exchange certificate proofs as sender. True requires mutual same-account verification.
pub async fn negotiate_trusted_initiator_detailed(
  conn : &@lan.FrameStream,
  exchange : @lan.Exchange,
  trust : TrustContext,
  remote_endpoint : Bytes,
) -> PeerVerification {
  let channel = exchange.channel()
  let auth = exchange.auth_secret()
  let remote = @lan.receive_share(conn, channel)
  let (signature, optional_signature, proof, _) = match
    @core.parse_sharing_paired_signatures(remote) {
    Ok(v) => v
    Err(e) => raise GoogleError(e)
  }
  let now = @env.now() / 1000UL
  let verified = trust.verify_self(
      auth,
      2,
      proof,
      signature,
      now,
      endpoint_info=remote_endpoint,
    ) ||
    (match optional_signature {
      Some(value) =>
        trust.verify_self(
          auth,
          2,
          proof,
          value,
          now,
          endpoint_info=remote_endpoint,
        )
      None => false
    })
  let signature_verified = trust.verify_known_signature(auth, 2, signature, now) ||
    (match optional_signature {
      Some(value) => trust.verify_known_signature(auth, 2, value, now)
      None => false
    })
  let paired = match
    trust.paired_message(auth, 1, remote_endpoint, @env.now() / 1000UL) {
    Ok(v) => v
    Err(e) => raise GoogleError(e)
  }
  @lan.send_share(conn, channel, paired)
  let result = match @core.sharing_paired_result(if verified { 1 } else { 3 }) {
    Ok(v) => v
    Err(e) => raise GoogleError(e)
  }
  @lan.send_share(conn, channel, result)
  let peer = @lan.receive_share(conn, channel)
  let peer_status = match @core.parse_sharing_paired_result(peer) {
    Ok(v) => v
    Err(e) => raise GoogleError(e)
  }
  if peer_status == 2 {
    raise GoogleError("peer rejected authentication")
  }
  { self_share: verified && peer_status == 1, signature_verified, }
}

///|
/// Exchange certificate proofs as receiver. True requires mutual same-account verification.
pub async fn negotiate_trusted_responder_detailed(
  conn : &@lan.FrameStream,
  exchange : @lan.Exchange,
  trust : TrustContext,
  remote_endpoint : Bytes,
) -> PeerVerification {
  let channel = exchange.channel()
  let auth = exchange.auth_secret()
  let t_build = @env.now()
  let paired = match
    trust.paired_message(auth, 2, remote_endpoint, @env.now() / 1000UL) {
    Ok(v) => v
    Err(e) => raise GoogleError(e)
  }
  println(
    "[Identity] Sending PairedKeyEncryption (\{paired.length()} bytes, build=\{@env.now() - t_build}ms)...",
  )
  let t_send1 = @env.now()
  @lan.send_share(conn, channel, paired)
  println(
    "[Identity] Sent PairedKeyEncryption (\{@env.now() - t_send1}ms); waiting for peer PairedKeyEncryption...",
  )
  let t_recv1 = @env.now()
  let remote = @lan.receive_share(conn, channel)
  println(
    "[Identity] Received peer PairedKeyEncryption (\{remote.length()} bytes, \{@env.now() - t_recv1}ms)",
  )
  let (signature, optional_signature, proof, _) = match
    @core.parse_sharing_paired_signatures(remote) {
    Ok(v) => v
    Err(e) => raise GoogleError(e)
  }
  let t_ver = @env.now()
  let now = @env.now() / 1000UL
  let verified = trust.verify_self(
      auth,
      1,
      proof,
      signature,
      now,
      endpoint_info=remote_endpoint,
    ) ||
    (match optional_signature {
      Some(value) =>
        trust.verify_self(
          auth,
          1,
          proof,
          value,
          now,
          endpoint_info=remote_endpoint,
        )
      None => false
    })
  let signature_verified = trust.verify_known_signature(auth, 1, signature, now) ||
    (match optional_signature {
      Some(value) => trust.verify_known_signature(auth, 1, value, now)
      None => false
    })
  println(
    "[Identity] Verified peer signature (\{@env.now() - t_ver}ms, self=\{verified}, known=\{signature_verified}); sending PairedKeyResult...",
  )
  let result = match @core.sharing_paired_result(if verified { 1 } else { 3 }) {
    Ok(v) => v
    Err(e) => raise GoogleError(e)
  }
  let t_send2 = @env.now()
  @lan.send_share(conn, channel, result)
  println(
    "[Identity] Sent PairedKeyResult (\{@env.now() - t_send2}ms); waiting for peer PairedKeyResult...",
  )
  let t_recv2 = @env.now()
  let peer = @lan.receive_share(conn, channel)
  let peer_status = match @core.parse_sharing_paired_result(peer) {
    Ok(v) => v
    Err(e) => raise GoogleError(e)
  }
  println(
    "[Identity] Received peer PairedKeyResult (status=\{peer_status}, \{@env.now() - t_recv2}ms)",
  )
  if peer_status == 2 {
    raise GoogleError("peer rejected authentication")
  }
  { self_share: verified && peer_status == 1, signature_verified, }
}

///|
/// Compatibility wrapper: true only for mutual same-account verification.
pub async fn negotiate_trusted_initiator(
  conn : &@lan.FrameStream,
  exchange : @lan.Exchange,
  trust : TrustContext,
  remote_endpoint : Bytes,
) -> Bool {
  negotiate_trusted_initiator_detailed(conn, exchange, trust, remote_endpoint).self_share
}

///|
/// Compatibility wrapper: true only for mutual same-account verification.
pub async fn negotiate_trusted_responder(
  conn : &@lan.FrameStream,
  exchange : @lan.Exchange,
  trust : TrustContext,
  remote_endpoint : Bytes,
) -> Bool {
  negotiate_trusted_responder_detailed(conn, exchange, trust, remote_endpoint).self_share
}
