///|
/// Encode a positive 32-byte coordinate as a protobuf signed big integer.
fn ukey_integer(value : Bytes) -> Bytes {
  if (value[0].to_int() & 128) == 0 {
    return value
  }
  let result : Array[Byte] = [b'\x00']
  for b in value {
    result.push(b)
  }
  Bytes::from_array(result)
}

///|
/// Encode an uncompressed P-256 point in GenericPublicKey protobuf form.
fn ukey_encode_public(public_key : Bytes) -> Bytes {
  let point : Array[Byte] = []
  append_bytes_field(point, 1, ukey_integer(copy_range(public_key, 1, 33)))
  append_bytes_field(point, 2, ukey_integer(copy_range(public_key, 33, 65)))
  let generic : Array[Byte] = [b'\x08', b'\x01']
  append_bytes_field(generic, 2, Bytes::from_array(point))
  Bytes::from_array(generic)
}

///|
/// Parse a P-256 point without validating curve membership.
fn ukey_decode_public(public : Bytes) -> Result[Bytes, String] {
  let generic = match decode_fields(public) {
    Ok(v) => v
    Err(e) => return Err(e)
  }
  if field_number(generic, 1) != Some(1UL) {
    return Err("expected P-256 public key")
  }
  guard field_bytes(generic, 2) is Some(point_data) else {
    return Err("missing P-256 point")
  }
  let point = match decode_fields(point_data) {
    Ok(v) => v
    Err(e) => return Err(e)
  }
  guard field_bytes(point, 1) is Some(x) else {
    return Err("missing X coordinate")
  }
  guard field_bytes(point, 2) is Some(y) else {
    return Err("missing Y coordinate")
  }
  let out : Array[Byte] = [b'\x04']
  for coordinate in [x, y] {
    if coordinate.length() == 0 || coordinate.length() > 33 {
      return Err("invalid P-256 coordinate")
    }
    let start = if coordinate.length() == 33 { 1 } else { 0 }
    if start == 1 && coordinate[0] != b'\x00' {
      return Err("invalid P-256 coordinate")
    }
    let length = coordinate.length() - start
    for _ in 0..<(32 - length) {
      out.push(b'\x00')
    }
    for i in start..<coordinate.length() {
      out.push(coordinate[i])
    }
  }
  Ok(Bytes::from_array(out))
}

///|
/// Build a UKEY2 client initialization and its committed finish message.
/// `public_key` must be a validated uncompressed P-256 point.
pub fn ukey_client_init(
  public_key : Bytes,
  random : Bytes,
) -> Result[(Bytes, Bytes), String] {
  if public_key.length() != 65 ||
    public_key[0] != b'\x04' ||
    random.length() != 32 {
    return Err("invalid P-256 public key or random")
  }
  let generic = ukey_encode_public(public_key)
  let finished : Array[Byte] = []
  append_bytes_field(finished, 1, generic)
  let finish_envelope : Array[Byte] = [b'\x08', b'\x04']
  append_bytes_field(finish_envelope, 2, Bytes::from_array(finished))
  let finish_wire = Bytes::from_array(finish_envelope)
  let commitment : Array[Byte] = [b'\x08', b'\x64']
  append_bytes_field(commitment, 2, @crypto.sha512(finish_wire))
  let init : Array[Byte] = [b'\x08', b'\x01']
  append_bytes_field(init, 2, random)
  append_bytes_field(init, 3, Bytes::from_array(commitment))
  append_bytes_field(init, 4, b"AES_256_CBC-HMAC_SHA256")
  let envelope : Array[Byte] = [b'\x08', b'\x02']
  append_bytes_field(envelope, 2, Bytes::from_array(init))
  Ok((Bytes::from_array(envelope), finish_wire))
}

///|
/// Parse a server-init P-256 point. The caller must validate the point
/// using its ECDH implementation before performing scalar multiplication.
pub fn ukey_server_public_key(server_wire : Bytes) -> Result[Bytes, String] {
  let envelope = match decode_fields(server_wire) {
    Ok(v) => v
    Err(e) => return Err(e)
  }
  if field_number(envelope, 1) != Some(3UL) {
    return Err("expected UKEY2 server init")
  }
  guard field_bytes(envelope, 2) is Some(body) else {
    return Err("missing server init")
  }
  let init = match decode_fields(body) {
    Ok(v) => v
    Err(e) => return Err(e)
  }
  if field_number(init, 1) != Some(1UL) || field_number(init, 3) != Some(100UL) {
    return Err("unsupported UKEY2 version or cipher")
  }
  guard field_bytes(init, 2) is Some(random) else {
    return Err("missing server random")
  }
  if random.length() != 32 {
    return Err("invalid server random")
  }
  guard field_bytes(init, 4) is Some(public) else {
    return Err("missing public key")
  }
  ukey_decode_public(public)
}

///|
/// Derive UKEY2 authentication secret from a validated ECDH shared secret.
pub fn ukey_auth_secret(
  ecdh_secret : Bytes,
  client_init : Bytes,
  server_init : Bytes,
) -> Result[Bytes, String] {
  if ecdh_secret.length() != 32 ||
    client_init.length() == 0 ||
    server_init.length() == 0 {
    return Err("invalid UKEY2 inputs")
  }
  let transcript : Array[Byte] = []
  for b in client_init {
    transcript.push(b)
  }
  for b in server_init {
    transcript.push(b)
  }
  Ok(
    @crypto.hkdf_sha256(
      b"UKEY2 v1 auth",
      @crypto.sha256(ecdh_secret),
      Bytes::from_array(transcript),
      32,
    ),
  )
}

///|
/// Build the responder's server-init and return the client commitment.
pub fn ukey_server_init(
  client_wire : Bytes,
  public_key : Bytes,
  random : Bytes,
) -> Result[(Bytes, Bytes), String] {
  if public_key.length() != 65 ||
    public_key[0] != b'\x04' ||
    random.length() != 32 {
    return Err("invalid P-256 public key or random")
  }
  let envelope = match decode_fields(client_wire) {
    Ok(v) => v
    Err(e) => return Err(e)
  }
  if field_number(envelope, 1) != Some(2UL) {
    return Err("expected UKEY2 client init")
  }
  guard field_bytes(envelope, 2) is Some(body) else {
    return Err("missing client init")
  }
  let init = match decode_fields(body) {
    Ok(v) => v
    Err(e) => return Err(e)
  }
  if field_number(init, 1) != Some(1UL) ||
    field_bytes(init, 4) != Some(b"AES_256_CBC-HMAC_SHA256") {
    return Err("unsupported UKEY2 version or protocol")
  }
  guard field_bytes(init, 2) is Some(client_random) else {
    return Err("missing client random")
  }
  if client_random.length() != 32 {
    return Err("invalid client random")
  }
  let mut commitment : Bytes? = None
  for f in init {
    if f.number == 3 && f.wire == 2 {
      let item = match decode_fields(f.bytes_value) {
        Ok(v) => v
        Err(e) => return Err(e)
      }
      if field_number(item, 1) == Some(100UL) {
        if commitment is Some(_) {
          return Err("duplicate P-256 commitment")
        }
        commitment = field_bytes(item, 2)
        if commitment is None {
          return Err("missing commitment")
        }
      }
    }
  }
  guard commitment is Some(expected) else {
    return Err("missing P-256 commitment")
  }
  if expected.length() != 64 {
    return Err("invalid P-256 commitment")
  }
  let response : Array[Byte] = [b'\x08', b'\x01']
  append_bytes_field(response, 2, random)
  response.push(b'\x18')
  response.push(b'\x64')
  append_bytes_field(response, 4, ukey_encode_public(public_key))
  let wire : Array[Byte] = [b'\x08', b'\x03']
  append_bytes_field(wire, 2, Bytes::from_array(response))
  Ok((Bytes::from_array(wire), expected))
}

///|
/// Verify a client finish against its commitment and parse its P-256 point.
/// The caller must validate the returned point before ECDH.
pub fn ukey_client_public_key(
  finish : Bytes,
  commitment : Bytes,
) -> Result[Bytes, String] {
  if commitment.length() != 64 {
    return Err("invalid P-256 commitment")
  }
  let digest = @crypto.sha512(finish)
  let mut difference = 0
  for i = 0; i < 64; i = i + 1 {
    difference = difference | (digest[i].to_int() ^ commitment[i].to_int())
  }
  if difference != 0 {
    return Err("client key commitment mismatch")
  }
  let envelope = match decode_fields(finish) {
    Ok(v) => v
    Err(e) => return Err(e)
  }
  if field_number(envelope, 1) != Some(4UL) {
    return Err("expected UKEY2 client finish")
  }
  guard field_bytes(envelope, 2) is Some(body) else {
    return Err("missing client finish")
  }
  let fields = match decode_fields(body) {
    Ok(v) => v
    Err(e) => return Err(e)
  }
  guard field_bytes(fields, 1) is Some(public) else {
    return Err("missing P-256 public key")
  }
  ukey_decode_public(public)
}

///|
/// UKEY2 initiator state. Each instance is valid for one exchange only.
pub struct UkeyInitiator {
  private_key : Bytes
  init : Bytes
  finish : Bytes
  mut used : Bool
}

///|
/// Generate a fresh UKEY2 initiator and its ephemeral key pair.
pub fn ukey_initiator_new() -> Result[UkeyInitiator, String] {
  let private_key = match p256_generate() {
    Ok(v) => v
    Err(e) => return Err(e)
  }
  let public_key = match p256_public(private_key) {
    Ok(v) => v
    Err(e) => return Err(e)
  }
  let random = @seed.bytes(32, @random.source) catch {
    _ => return Err("secure random generation failed")
  }
  let (init, finish) = match ukey_client_init(public_key, random) {
    Ok(v) => v
    Err(e) => return Err(e)
  }
  Ok(UkeyInitiator::{ private_key, init, finish, used: false, })
}

///|
/// Return the wire message to send to the responder.
pub fn UkeyInitiator::initial_message(self : UkeyInitiator) -> Bytes {
  self.init
}

///|
/// Validate the server, complete ECDH, and return finish, shared secret and auth secret.
pub fn UkeyInitiator::finish_exchange(
  self : UkeyInitiator,
  server_init : Bytes,
) -> Result[(Bytes, Bytes, Bytes), String] {
  if self.used {
    return Err("UKEY2 initiator already used")
  }
  self.used = true
  let peer = match ukey_server_public_key(server_init) {
    Ok(v) => v
    Err(e) => return Err(e)
  }
  let shared = match p256_shared(self.private_key, peer) {
    Ok(v) => v
    Err(e) => return Err(e)
  }
  let auth = match ukey_auth_secret(shared, self.init, server_init) {
    Ok(v) => v
    Err(e) => return Err(e)
  }
  Ok((self.finish, shared, auth))
}

///|
/// UKEY2 responder state. Each instance is valid for one exchange only.
pub struct UkeyResponder {
  private_key : Bytes
  client_init : Bytes
  server_init : Bytes
  commitment : Bytes
  mut used : Bool
}

///|
/// Validate a client init and create a responder with fresh randomness.
pub fn ukey_responder_new(client_init : Bytes) -> Result[UkeyResponder, String] {
  let private_key = match p256_generate() {
    Ok(v) => v
    Err(e) => return Err(e)
  }
  let public_key = match p256_public(private_key) {
    Ok(v) => v
    Err(e) => return Err(e)
  }
  let random = @seed.bytes(32, @random.source) catch {
    _ => return Err("secure random generation failed")
  }
  let (server_init, commitment) = match
    ukey_server_init(client_init, public_key, random) {
    Ok(v) => v
    Err(e) => return Err(e)
  }
  Ok(UkeyResponder::{
    private_key,
    client_init,
    server_init,
    commitment,
    used: false,
  })
}

///|
/// Return the wire message to send to the initiator.
pub fn UkeyResponder::initial_message(self : UkeyResponder) -> Bytes {
  self.server_init
}

///|
/// Verify the commitment and peer point before completing ECDH.
pub fn UkeyResponder::finish_exchange(
  self : UkeyResponder,
  finish : Bytes,
) -> Result[(Bytes, Bytes), String] {
  if self.used {
    return Err("UKEY2 responder already used")
  }
  self.used = true
  let peer = match ukey_client_public_key(finish, self.commitment) {
    Ok(v) => v
    Err(e) => return Err(e)
  }
  let shared = match p256_shared(self.private_key, peer) {
    Ok(v) => v
    Err(e) => return Err(e)
  }
  let auth = match
    ukey_auth_secret(shared, self.client_init, self.server_init) {
    Ok(v) => v
    Err(e) => return Err(e)
  }
  Ok((shared, auth))
}
