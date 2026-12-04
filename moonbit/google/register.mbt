///|
/// Validate a stored identity and construct its exact PublishDevice request.
fn identity_publish_request(
  encoded : String,
  now : UInt64,
) -> (Bytes, Bool) raise {
  let json = @json.parse(
    encoded,
    preserve_number_repr=true,
    reject_duplicate_keys=true,
  ) catch {
    _ => raise GoogleError("invalid local identity")
  }
  guard json
    is {
      "device_id": String(device_id),
      "name": String(name),
      "certificates": Array(entries),
      ..
    } else {
    raise GoogleError("invalid local identity")
  }
  let mut active = false
  let mut latest = 0UL
  let records : Array[@core.IdentityCredential] = []
  for entry in entries {
    guard entry
      is {
        "certificate": String(data64),
        "private_key": String(key64),
        "id": Number(_, repr=Some(id_text)),
        ..
      } else {
      raise GoogleError("invalid local credential")
    }
    let id = @string.parse_uint64(id_text) catch {
      _ => raise GoogleError("invalid credential ID")
    }
    let data = @base64.decode(data64[:], kind=Std) catch {
      _ => raise GoogleError("invalid local certificate")
    }
    let key = @base64.decode(key64[:], kind=Std) catch {
      _ => raise GoogleError("invalid local private key")
    }
    let cert = match @core.parse_public_certificate(data) {
      Ok(v) => v
      Err(e) => raise GoogleError(e)
    }
    if !cert.self_share {
      raise GoogleError("identity is not a self-share certificate")
    }
    match @core.certificate_account(cert) {
      Ok(_) => ()
      Err(e) => raise GoogleError(e)
    }
    match @core.PrivateIdentity::from_pkcs8(cert, key) {
      Ok(_) => ()
      Err(e) => raise GoogleError(e)
    }
    if cert.start_seconds <= now && now < cert.end_seconds {
      active = true
    }
    if cert.end_seconds > latest {
      latest = cert.end_seconds
    }
    records.push({ id, certificate: data, expires: cert.end_seconds, })
  }
  if !active {
    raise GoogleError("local identity has no active certificate")
  }
  let request = match @core.publish_device_request(device_id, name, records) {
    Ok(v) => v
    Err(e) => raise GoogleError(e)
  }
  (request, latest > now + 172800UL)
}

///|
/// An expired pending identity must be regenerated; malformed data is preserved.
fn pending_publish_request(
  encoded : String,
  now : UInt64,
) -> (Bytes, Bool)? raise {
  Some(identity_publish_request(encoded, now)) catch {
    GoogleError("local identity has no active certificate") => None
    err => raise err
  }
}

///|
async fn publish_identity_request(
  access_token : String,
  request : Bytes,
) -> Unit {
  ignore(
    grpc_call(
      "nearby.googleapis.com",
      "google.nearby.identity.v1.NearbyService",
      "PublishDevice",
      access_token,
      request,
      None,
    ),
  )
}

///|
/// Register an identity, or renew it with crash-safe pending credentials.
pub async fn register_identity(
  client : @core.WindowsClient,
  access_token : String,
  force~ : Bool = false,
) -> Unit {
  let service = "openquickshare.google.private_identity"
  let pending_name = client.id + ":pending"
  let store = SecretStore::open()
  @async.with_task_group() <| group => {
    group.add_defer(() => @async.protect_from_cancel(() => store.close()))
    let now = @env.now() / 1000UL
    let old = store.get(service, client.id)
    let pending = store.get(service, pending_name)
    if pending is Some(saved) {
      let current = match pending_publish_request(saved, now) {
        Some(_) => saved
        None => {
          ignore(sync_certificates(client, access_token))
          let trust = load_trust(client)
          let regenerated = prepare_pending_identity(trust, Some(saved), now)
          // Persist before publication so an interrupted retry can be resumed.
          store.put(service, pending_name, regenerated)
          regenerated
        }
      }
      let (request, _) = identity_publish_request(current, now)
      publish_identity_request(access_token, request)
      store.put(service, client.id, current)
      ignore(store.delete(service, pending_name))
      ignore(sync_certificates(client, access_token))
      return
    }
    if !force && old is Some(saved) {
      let parsed = Some(identity_publish_request(saved, now)) catch {
        _ => None
      }
      if parsed is Some((request, true)) {
        publish_identity_request(access_token, request)
        return
      }
    }
    ignore(sync_certificates(client, access_token))
    let trust = load_trust(client)
    let generated = prepare_pending_identity(trust, old, now)
    let (request, _) = identity_publish_request(generated, now)
    store.put(service, pending_name, generated)
    publish_identity_request(access_token, request)
    store.put(service, client.id, generated)
    ignore(store.delete(service, pending_name))
    ignore(sync_certificates(client, access_token))
  }
}

///|
/// Reuse local metadata only when Google returns the matching self credential.
fn registered_template(
  identities : Array[@core.PrivateIdentity],
  shared : @core.PublicCertificate,
) -> @core.PublicCertificate? {
  for identity in identities {
    let local = identity.certificate()
    if local.secret_id == shared.secret_id &&
      local.public_key == shared.public_key &&
      local.authenticity_key == shared.authenticity_key &&
      local.metadata_tag == shared.metadata_tag &&
      local.encrypted_metadata == shared.encrypted_metadata {
      return Some(local)
    }
  }
  None
}

///|
fn registration_template(
  trust : TrustContext,
  now : UInt64,
) -> @core.PublicCertificate? raise {
  let mut template : @core.PublicCertificate? = None
  let mut account : Bytes? = None
  for cert in trust.certificates {
    if !cert.self_share || cert.start_seconds > now || cert.end_seconds <= now {
      continue
    }
    let candidate = if cert.metadata_key.is_empty() {
      guard registered_template(trust.identities, cert) is Some(local) else {
        continue
      }
      local
    } else {
      cert
    }
    let account_value = match @core.certificate_account(candidate) {
      Ok(v) => v
      Err(_) => continue
    }
    match account {
      Some(existing) =>
        if existing != account_value {
          raise GoogleError("ambiguous self-share account certificates")
        }
      None => {
        account = Some(account_value)
        template = Some(candidate)
      }
    }
  }
  template
}

///|
async fn prepare_pending_identity(
  trust : TrustContext,
  old : String?,
  now : UInt64,
) -> String {
  if registration_template(trust, now) is Some(_) {
    return generate_pending_identity(trust, old, now)
  }
  let endpoints : Array[Bytes] = []
  @async.with_task_group() <| group => {
    group.spawn_bg(() => {
      let peers = @lan.scan_lan() catch { _ => [] }
      for peer in peers {
        endpoints.push(peer.endpoint_info)
      }
    })
    group.spawn_bg(() => {
      let peers = @bluez.scan_ble(5000) catch { _ => [] }
      for peer in peers {
        endpoints.push(peer.endpoint_info)
      }
    })
  }
  let certificates = trust.certificates.copy()
  for endpoint in endpoints {
    if endpoint.length() < 17 {
      continue
    }
    let advertised = endpoint[1:17].to_owned()
    for cert in trust.certificates {
      if !cert.self_share || cert.metadata_key.length() != 0 {
        continue
      }
      if @core.resolve_certificate_advertisement(cert, advertised)
        is Some(resolved) {
        certificates.push(resolved)
      }
    }
  }
  generate_pending_identity(
    { ..trust, certificates, },
    old,
    @env.now() / 1000UL,
  )
}

///|
/// Generate pending keys from synchronized self-share certificate metadata.
/// The returned JSON contains private keys and must be kept in Secret Service.
fn generate_pending_identity(
  trust : TrustContext,
  old : String?,
  now : UInt64,
) -> String raise {
  if now < 300UL || now > 9223372036854000000UL {
    raise GoogleError("invalid system time")
  }
  guard registration_template(trust, now) is Some(source) else {
    raise GoogleError(
      "no usable same-account certificate; make a same-account Quick Share device discoverable",
    )
  }
  let mut device_id = random_file_id()
  let mut name = "OpenQuickShare"
  let previous : Array[String] = []
  match old {
    Some(value) => {
      let json = @json.parse(
        value,
        preserve_number_repr=true,
        reject_duplicate_keys=true,
      ) catch {
        _ => raise GoogleError("invalid existing local identity")
      }
      guard json
        is {
          "device_id": String(existing_id),
          "name": String(existing_name),
          "certificates": Array(entries),
          ..
        } else {
        raise GoogleError("invalid existing local identity")
      }
      device_id = existing_id
      name = existing_name
      let all = entries.copy()
      match json {
        { "previous_certificates": Array(values), .. } =>
          for entry in values {
            all.push(entry)
          }
        _ => ()
      }
      for entry in all {
        guard entry
          is { "certificate": String(encoded), "private_key": String(_), .. } else {
          raise GoogleError("invalid existing certificate record")
        }
        let data = @base64.decode(encoded[:], kind=Std) catch {
          _ => raise GoogleError("invalid existing certificate")
        }
        let cert = match @core.parse_public_certificate(data) {
          Ok(v) => v
          Err(e) => raise GoogleError(e)
        }
        if cert.end_seconds > now {
          previous.push(entry.stringify())
        }
      }
    }
    None => ()
  }
  let name_bytes = @utf8.encode(name)
  if name_bytes.length() < 1 || name_bytes.length() > 32 {
    raise GoogleError("invalid local identity name")
  }
  let output = StringBuilder()
  output.write_string(
    "{\"version\":1,\"device_id\":\{Json(device_id).stringify()},\"name\":\{Json(name).stringify()},\"certificates\":[",
  )
  for i = 0; i < 3; i = i + 1 {
    let scalar = match @core.p256_generate() {
      Ok(v) => v
      Err(e) => raise GoogleError(e)
    }
    let secret = @seed.bytes(32, @random.source)
    let metadata_key = @seed.bytes(14, @random.source)
    let start = now - 300UL + i.to_uint64() * 172800UL
    let end = start + 172800UL
    let credential = match
      @core.generate_identity_credential(
        source, name_bytes, scalar, secret, metadata_key, start, end,
      ) {
      Ok(v) => v
      Err(e) => raise GoogleError(e)
    }
    let random = @seed.bytes(8, @random.source)
    let mut id = 0UL
    for byte in random {
      id = (id << 8) | byte.to_uint64()
    }
    id = id & 9223372036854775807UL
    if i > 0 {
      output.write_char(',')
    }
    let cert64 = @base64.encode(
      credential.certificate[:],
      kind=Std,
      padding=true,
    )
    let key64 = @base64.encode(
      credential.private_key[:],
      kind=Std,
      padding=true,
    )
    output.write_string(
      "{\"certificate\":\"\{cert64}\",\"private_key\":\"\{key64}\",\"id\":\{id}}",
    )
  }
  output.write_string("],\"previous_certificates\":[")
  for i = 0; i < previous.length(); i = i + 1 {
    if i > 0 {
      output.write_char(',')
    }
    output.write_string(previous[i])
  }
  output.write_string("]}")
  output.to_string()
}

///|
/// Renew a previously registered identity only when expiry approaches or an
/// interrupted registration has pending keys. An unregistered client is left alone.
pub async fn refresh_identity_if_needed(client : @core.WindowsClient) -> Unit {
  let service = "openquickshare.google.private_identity"
  let store = SecretStore::open()
  let (old, pending, refresh_token) = @async.with_task_group() <| group => {
    group.add_defer(() => @async.protect_from_cancel(() => store.close()))
    let old = store.get(service, client.id)
    let pending = store.get(service, client.id + ":pending")
    let refresh_token = store.get("openquickshare.google.oauth", client.id)
    (old, pending, refresh_token)
  }
  if old is None && pending is None {
    return
  }
  let now = @env.now() / 1000UL
  if pending is None && old is Some(saved) {
    let parsed = Some(identity_publish_request(saved, now)) catch { _ => None }
    if parsed is Some((_, true)) {
      return
    }
  }
  guard refresh_token is Some(token) else {
    raise GoogleError("Google sign-in required to renew local identity")
  }
  let access = refresh(client, token)
  register_identity(client, access.access_token)
}
