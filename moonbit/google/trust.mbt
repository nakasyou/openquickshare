///|
/// Locally held identities and synchronized, unexpired public certificates.
pub struct TrustContext {
  identities : Array[@core.PrivateIdentity]
  certificates : Array[@core.PublicCertificate]
}

///|
pub fn TrustContext::identity_count(self : TrustContext) -> Int32 {
  self.identities.length()
}

///|
pub fn TrustContext::certificate_count(self : TrustContext) -> Int32 {
  self.certificates.length()
}

///|
fn parse_identity_entries(
  json : Json,
  now_seconds : UInt64,
) -> Array[@core.PrivateIdentity] {
  let result : Array[@core.PrivateIdentity] = []
  let mut entries : Array[Json] = []
  match json {
    { "certificates": Array(values), .. } => entries = values.copy()
    _ => return result
  }
  match json {
    { "previous_certificates": Array(previous), .. } =>
      for item in previous {
        entries.push(item)
      }
    _ => ()
  }
  for entry in entries {
    guard entry
      is {
        "certificate": String(cert_base64),
        "private_key": String(key_base64),
        ..
      } else {
      continue
    }
    let data = @base64.decode(cert_base64[:], kind=Std) catch { _ => continue }
    let cert = match @core.parse_public_certificate(data) {
      Ok(v) => v
      Err(_) => continue
    }
    if !cert.self_share ||
      cert.metadata_key.length() != 14 ||
      now_seconds < cert.start_seconds ||
      now_seconds >= cert.end_seconds {
      continue
    }
    let key = @base64.decode(key_base64[:], kind=Std) catch { _ => continue }
    match @core.PrivateIdentity::from_pkcs8(cert, key) {
      Ok(identity) => result.push(identity)
      Err(_) => ()
    }
  }
  result
}

///|
fn parse_certificate_entries(
  json : Json,
  now_seconds : UInt64,
) -> Result[Array[@core.PublicCertificate], String] {
  guard json is Array(entries) else { return Err("invalid certificate cache") }
  let result : Array[@core.PublicCertificate] = []
  for entry in entries {
    guard entry
      is { "data": String(data_base64), "expires": Number(expires, ..), .. } else {
      return Err("invalid certificate cache entry")
    }
    if expires < 0.0 || expires > 253402300799.0 {
      return Err("invalid certificate expiry")
    }
    let seconds = expires.to_int64()
    if seconds.reinterpret_as_uint64() <= now_seconds {
      continue
    }
    let data = @base64.decode(data_base64[:], kind=Std) catch {
      _ => return Err("invalid cached certificate")
    }
    // Shared credentials can include certificates without the fields we use.
    let cert = match @core.parse_public_certificate(data) {
      Ok(v) => v
      Err(_) => continue
    }
    if cert.start_seconds <= now_seconds && now_seconds < cert.end_seconds {
      result.push(cert)
    }
  }
  Ok(result)
}

///|
/// Load existing local private identities and synchronized public certificates.
pub async fn load_trust(client : @core.WindowsClient) -> TrustContext {
  let store = SecretStore::open()
  @async.with_task_group() <| group => {
    group.add_defer(() => @async.protect_from_cancel(() => store.close()))
    let now = @env.now() / 1000UL
    let identities = match
      store.get("openquickshare.google.private_identity", client.id) {
      Some(data) => {
        let json = @json.parse(data) catch {
          _ => raise GoogleError("invalid private identity cache")
        }
        parse_identity_entries(json, now)
      }
      None => []
    }
    let certificates = match
      store.get("openquickshare.google.certificates", client.id) {
      Some(data) => {
        let json = @json.parse(data) catch {
          _ => raise GoogleError("invalid public certificate cache")
        }
        match parse_certificate_entries(json, now) {
          Ok(v) => v
          Err(e) => raise GoogleError(e)
        }
      }
      None => []
    }
    { identities, certificates, }
  }
}

///|
/// A self-share identity is accepted only after signature, account, expiry and
/// local-secret proof all match; unrecognized peers return false.
pub fn TrustContext::verify_self(
  self : TrustContext,
  auth_secret : Bytes,
  role : Int32,
  proof : Bytes,
  signature : Bytes,
  now_seconds : UInt64,
  endpoint_info~ : Bytes = b"",
) -> Bool {
  for identity in self.identities {
    for cert in self.certificates {
      let remote = if cert.metadata_key.is_empty() &&
        endpoint_info.length() >= 17 {
        match
          @core.resolve_certificate_advertisement(
            cert,
            endpoint_info[1:17].to_owned(),
          ) {
          Some(value) => value
          None => continue
        }
      } else {
        cert
      }
      if @core.verify_self_share(
          identity.certificate(),
          remote,
          auth_secret,
          role,
          proof,
          signature,
          now_seconds,
        ) {
        return true
      }
    }
  }
  false
}

///|
/// Verify a signature against any unexpired Google-synchronized certificate.
/// A matching signature alone does not establish same-account ownership.
pub fn TrustContext::verify_known_signature(
  self : TrustContext,
  auth_secret : Bytes,
  role : Int32,
  signature : Bytes,
  now_seconds : UInt64,
) -> Bool {
  for cert in self.certificates {
    if @core.certificate_verify_signature(
        cert, auth_secret, role, signature, now_seconds,
      ) {
      return true
    }
  }
  false
}

///|
/// Sign with an active local identity and include proof for a matching advertised peer.
pub fn TrustContext::paired_message(
  self : TrustContext,
  auth_secret : Bytes,
  role : Int32,
  endpoint_info : Bytes,
  now_seconds : UInt64,
) -> Result[Bytes, String] {
  let mut selected : @core.PrivateIdentity? = None
  for identity in self.identities {
    let cert = identity.certificate()
    if cert.start_seconds <= now_seconds && now_seconds < cert.end_seconds {
      selected = Some(identity)
      break
    }
  }
  guard selected is Some(identity) else {
    return Err("no active local identity")
  }
  let signature = match identity.sign(auth_secret, role) {
    Ok(v) => v
    Err(e) => return Err(e)
  }
  let mut secret = @seed.bytes(6, @random.source) catch {
    _ => return Err("secure random generation failed")
  }
  if endpoint_info.length() >= 17 {
    let advertised = endpoint_info[1:17].to_owned()
    for cert in self.certificates {
      if cert.start_seconds > now_seconds || cert.end_seconds <= now_seconds {
        continue
      }
      if @core.resolve_certificate_advertisement(cert, advertised) is Some(_) {
        secret = match @core.certificate_secret_proof(cert, auth_secret) {
          Ok(v) => v
          Err(e) => return Err(e)
        }
        break
      }
    }
  }
  Ok(@core.sharing_paired_key(signature, secret, None))
}

///|
/// Build endpoint info identifying an active local certificate to trusted peers.
pub fn TrustContext::endpoint_info(
  self : TrustContext,
  name : Bytes,
  now_seconds : UInt64,
) -> Result[Bytes, String] {
  if name.length() < 1 || name.length() > 32 {
    return Err("invalid endpoint name")
  }
  for identity in self.identities {
    let cert = identity.certificate()
    if cert.start_seconds > now_seconds || cert.end_seconds <= now_seconds {
      continue
    }
    let salt = @seed.bytes(2, @random.source) catch {
      _ => return Err("secure random generation failed")
    }
    let encrypted = match @core.certificate_advertisement(cert, salt) {
      Ok(v) => v
      Err(e) => return Err(e)
    }
    let output : Array[Byte] = [b'\x22']
    for b in encrypted {
      output.push(b)
    }
    output.push(name.length().to_byte())
    for b in name {
      output.push(b)
    }
    return Ok(Bytes::from_array(output))
  }
  Err("no active local identity")
}

///|
/// A matching advertisement is only a candidate. It is replayable; peers must
/// still prove possession of their signing key during the connection handshake.
pub fn TrustContext::advertised_same_account(
  self : TrustContext,
  endpoint_info : Bytes,
  now_seconds : UInt64,
) -> Bool {
  if endpoint_info.length() < 17 {
    return false
  }
  let advertised = endpoint_info[1:17].to_owned()
  for remote in self.certificates {
    if !remote.self_share ||
      remote.start_seconds > now_seconds ||
      now_seconds >= remote.end_seconds {
      continue
    }
    guard @core.resolve_certificate_advertisement(remote, advertised)
      is Some(resolved) else {
      continue
    }
    let remote_account = match @core.certificate_account(resolved) {
      Ok(value) => value
      Err(_) => continue
    }
    for identity in self.identities {
      let local_cert = identity.certificate()
      if !local_cert.self_share ||
        local_cert.start_seconds > now_seconds ||
        now_seconds >= local_cert.end_seconds {
        continue
      }
      match @core.certificate_account(local_cert) {
        Ok(account) if account == remote_account => return true
        _ => ()
      }
    }
  }
  false
}

///|
/// Match two advertisements to the same current self-share credential. This
/// identifies a candidate route, not an authenticated connection.
pub fn TrustContext::same_advertised_device(
  self : TrustContext,
  first : Bytes,
  second : Bytes,
  now_seconds : UInt64,
) -> Bool {
  if first.length() < 17 || second.length() < 17 {
    return false
  }
  if !self.advertised_same_account(first, now_seconds) ||
    !self.advertised_same_account(second, now_seconds) {
    return false
  }
  let first_key = first[1:17].to_owned()
  let second_key = second[1:17].to_owned()
  for cert in self.certificates {
    if !cert.self_share ||
      cert.start_seconds > now_seconds ||
      now_seconds >= cert.end_seconds {
      continue
    }
    if @core.resolve_certificate_advertisement(cert, first_key) is Some(_) &&
      @core.resolve_certificate_advertisement(cert, second_key) is Some(_) {
      return true
    }
  }
  false
}

///|
/// Identify the matching cached credential for display and scan-local grouping.
/// This does not authenticate the advertising device.
pub fn TrustContext::advertised_identity(
  self : TrustContext,
  endpoint_info : Bytes,
  now_seconds : UInt64,
) -> (Int32, String)? {
  if !self.advertised_same_account(endpoint_info, now_seconds) {
    return None
  }
  let advertised = endpoint_info[1:17].to_owned()
  for i = 0; i < self.certificates.length(); i = i + 1 {
    let cert = self.certificates[i]
    if !cert.self_share ||
      cert.start_seconds > now_seconds ||
      now_seconds >= cert.end_seconds {
      continue
    }
    guard @core.resolve_certificate_advertisement(cert, advertised)
      is Some(resolved) else {
      continue
    }
    let name = match @core.certificate_device_name(resolved) {
      Ok(bytes) => @utf8.decode(bytes) catch { _ => "" }
      Err(_) => ""
    }
    return Some((i, name))
  }
  None
}
