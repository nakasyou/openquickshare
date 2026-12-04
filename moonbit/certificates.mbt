///|
/// Nearby Identity certificate material. Callers must check validity and trust.
pub(all) struct PublicCertificate {
  secret_id : Bytes
  authenticity_key : Bytes
  public_key : Bytes
  metadata_key : Bytes
  encrypted_metadata : Bytes
  metadata_tag : Bytes
  start_seconds : UInt64
  end_seconds : UInt64
  self_share : Bool
}

///|
fn timestamp_seconds(
  fields : Array[ProtoField],
  number : Int32,
) -> Result[UInt64, String] {
  guard field_bytes(fields, number) is Some(data) else {
    return Err("missing certificate validity")
  }
  let timestamp = match decode_fields(data) {
    Ok(v) => v
    Err(e) => return Err(e)
  }
  Ok(field_number(timestamp, 1).unwrap_or(0UL))
}

///|
pub fn parse_public_certificate(
  data : Bytes,
) -> Result[PublicCertificate, String] {
  let fields = match decode_fields(data) {
    Ok(v) => v
    Err(e) => return Err(e)
  }
  guard field_bytes(fields, 1) is Some(secret_id) &&
    field_bytes(fields, 2) is Some(authenticity_key) &&
    field_bytes(fields, 3) is Some(public_key) &&
    field_bytes(fields, 8) is Some(encrypted_metadata) &&
    field_bytes(fields, 9) is Some(metadata_tag) else {
    return Err("missing certificate fields")
  }
  let metadata_key = field_bytes(fields, 7).unwrap_or(b"")
  if secret_id.length() == 0 ||
    authenticity_key.length() != 32 ||
    (metadata_key.length() != 0 && metadata_key.length() != 14) ||
    metadata_tag.length() != 32 ||
    encrypted_metadata.length() < 16 {
    return Err("invalid certificate fields")
  }
  let start_seconds = match timestamp_seconds(fields, 4) {
    Ok(v) => v
    Err(e) => return Err(e)
  }
  let end_seconds = match timestamp_seconds(fields, 5) {
    Ok(v) => v
    Err(e) => return Err(e)
  }
  if start_seconds >= end_seconds || end_seconds > 9223372036854775807UL {
    return Err("invalid certificate validity")
  }
  Ok({
    secret_id,
    authenticity_key,
    public_key,
    metadata_key,
    encrypted_metadata,
    metadata_tag,
    start_seconds,
    end_seconds,
    self_share: field_number(fields, 10) == Some(1UL),
  })
}

///|
fn constant_equal(a : Bytes, b : Bytes) -> Bool {
  if a.length() != b.length() {
    return false
  }
  let mut difference = 0
  for i = 0; i < a.length(); i = i + 1 {
    difference = difference | (a[i].to_int() ^ b[i].to_int())
  }
  difference == 0
}

///|
/// Authenticate and decrypt the account identifier inside a certificate.
pub fn certificate_metadata(cert : PublicCertificate) -> Result[Bytes, String] {
  if cert.metadata_key.length() != 14 ||
    cert.authenticity_key.length() != 32 ||
    cert.encrypted_metadata.length() < 16 {
    return Err("invalid certificate metadata")
  }
  let expected = @crypto.hmac_sha256(
    Bytes::make(32, b'\x00'),
    cert.metadata_key,
  )
  if !constant_equal(expected, cert.metadata_tag) {
    return Err("invalid certificate metadata tag")
  }
  let key = @crypto.hkdf_sha256(b"", cert.metadata_key, b"", 32)
  let nonce = @crypto.hkdf_sha256(b"", cert.authenticity_key, b"", 12)
  let data = cert.encrypted_metadata
  let plaintext = match
    @crypto.aes_gcm_decrypt(
      copy_range(data, 0, data.length() - 16),
      key,
      nonce,
      b"",
      copy_range(data, data.length() - 16, data.length()),
    ) {
    Ok(v) => v
    Err(_) => return Err("certificate metadata authentication failed")
  }
  Ok(plaintext)
}

///|
/// Authenticate and decrypt the account identifier inside a certificate.
pub fn certificate_account(cert : PublicCertificate) -> Result[Bytes, String] {
  let plaintext = match certificate_metadata(cert) {
    Ok(v) => v
    Err(e) => return Err(e)
  }
  let fields = match decode_fields(plaintext) {
    Ok(v) => v
    Err(e) => return Err(e)
  }
  guard field_bytes(fields, 6) is Some(account) && account.length() > 0 else {
    return Err("missing certificate account")
  }
  Ok(account)
}

///|
/// Read the device name from authenticated certificate metadata, when present.
pub fn certificate_device_name(
  cert : PublicCertificate,
) -> Result[Bytes, String] {
  let metadata = match certificate_metadata(cert) {
    Ok(v) => v
    Err(e) => return Err(e)
  }
  let fields = match decode_fields(metadata) {
    Ok(v) => v
    Err(e) => return Err(e)
  }
  match field_bytes(fields, 1) {
    Some(name) => Ok(name)
    None => Err("missing device name")
  }
}

///|
/// Derive the 16-byte private-identity advertisement from the certificate.
pub fn certificate_advertisement(
  cert : PublicCertificate,
  salt : Bytes,
) -> Result[Bytes, String] {
  if salt.length() != 2 ||
    cert.authenticity_key.length() != 32 ||
    cert.metadata_key.length() != 14 {
    return Err("invalid advertisement parameters")
  }
  let iv = @crypto.hkdf_sha256(b"", salt, b"", 16)
  Ok(salt + @crypto.aes_ctr(cert.metadata_key, cert.authenticity_key, iv))
}

///|
/// Recover the advertised metadata key and confirm it against the certificate tag.
pub fn resolve_certificate_advertisement(
  cert : PublicCertificate,
  advertised : Bytes,
) -> PublicCertificate? {
  guard advertised.length() == 16 && cert.authenticity_key.length() == 32 else {
    return None
  }
  let salt = advertised[:2].to_owned()
  let iv = @crypto.hkdf_sha256(b"", salt, b"", 16)
  let key = @crypto.aes_ctr(
    advertised[2:].to_owned(),
    cert.authenticity_key,
    iv,
  )
  let tag = @crypto.hmac_sha256(Bytes::make(32, b'\x00'), key)
  if !constant_equal(tag, cert.metadata_tag) {
    return None
  }
  Some({ ..cert, metadata_key: key, })
}

///|
/// Verify the six-byte proof that the peer knows a local certificate secret.
pub fn certificate_secret_matches(
  cert : PublicCertificate,
  auth_secret : Bytes,
  proof : Bytes,
) -> Bool {
  if cert.authenticity_key.length() != 32 ||
    auth_secret.length() != 32 ||
    proof.length() != 6 {
    return false
  }
  constant_equal(
    @crypto.hkdf_sha256(cert.authenticity_key, auth_secret, b"", 6),
    proof,
  )
}

///|
fn der_signature_raw(signature : Bytes) -> Bytes? {
  if signature.length() < 8 ||
    signature.length() > 72 ||
    signature[0] != b'\x30' ||
    signature[1].to_int() != signature.length() - 2 {
    return None
  }
  let mut pos = 2
  let raw : Array[Byte] = []
  for _ in 0..<2 {
    if pos + 2 > signature.length() || signature[pos] != b'\x02' {
      return None
    }
    let len = signature[pos + 1].to_int()
    pos += 2
    if len < 1 || len > 33 || len > signature.length() - pos {
      return None
    }
    let start = pos
    pos += len
    if (signature[start].to_int() & 0x80) != 0 {
      return None
    }
    if len > 1 &&
      signature[start] == b'\x00' &&
      (signature[start + 1].to_int() & 0x80) == 0 {
      return None
    }
    let skip = if len == 33 && signature[start] == b'\x00' { 1 } else { 0 }
    if len - skip > 32 {
      return None
    }
    for _ in 0..<(32 - (len - skip)) {
      raw.push(b'\x00')
    }
    for j = start + skip; j < pos; j = j + 1 {
      raw.push(signature[j])
    }
  }
  if pos != signature.length() {
    return None
  }
  Some(Bytes::from_array(raw))
}

///|
/// Verify a P-256 ECDSA DER signature against a Google-synchronized certificate.
pub fn certificate_verify_signature(
  cert : PublicCertificate,
  auth_secret : Bytes,
  role : Int32,
  signature : Bytes,
  now_seconds : UInt64,
) -> Bool {
  if (role != 1 && role != 2) ||
    auth_secret.length() != 32 ||
    now_seconds < cert.start_seconds ||
    now_seconds >= cert.end_seconds {
    return false
  }
  let prefix = b"\x30\x59\x30\x13\x06\x07\x2a\x86\x48\xce\x3d\x02\x01\x06\x08\x2a\x86\x48\xce\x3d\x03\x01\x07\x03\x42\x00"
  if cert.public_key.length() != prefix.length() + 65 ||
    copy_range(cert.public_key, 0, prefix.length()) != prefix {
    return false
  }
  guard der_signature_raw(signature) is Some(raw_signature) else {
    return false
  }
  let point = copy_range(
    cert.public_key,
    prefix.length(),
    cert.public_key.length(),
  )
  let public_key = @ecdsa.PublicKey::new(point[:]) catch { _ => return false }
  let message = Bytes::from_array([role.to_byte()]) + auth_secret
  public_key.verify(message[:], raw_signature[:])
}

///|
/// Same-account acceptance requires both local-secret possession and a valid
/// signature on an unexpired same-account self-share certificate.
pub fn verify_self_share(
  local_cert : PublicCertificate,
  remote : PublicCertificate,
  auth_secret : Bytes,
  role : Int32,
  proof : Bytes,
  signature : Bytes,
  now_seconds : UInt64,
) -> Bool {
  if !local_cert.self_share ||
    !remote.self_share ||
    now_seconds < local_cert.start_seconds ||
    now_seconds >= local_cert.end_seconds ||
    !certificate_secret_matches(local_cert, auth_secret, proof) {
    return false
  }
  let local_account = match certificate_account(local_cert) {
    Ok(v) => v
    Err(_) => return false
  }
  let remote_account = match certificate_account(remote) {
    Ok(v) => v
    Err(_) => return false
  }
  constant_equal(local_account, remote_account) &&
  certificate_verify_signature(
    remote, auth_secret, role, signature, now_seconds,
  )
}

///|
/// A local self-share signing identity loaded from secure storage.
pub struct PrivateIdentity {
  cert : PublicCertificate
  private_scalar : Bytes
}

///|
/// Import a PKCS#8 P-256 signing key and require that it matches the certificate.
pub fn PrivateIdentity::from_pkcs8(
  cert : PublicCertificate,
  key_der : Bytes,
) -> Result[PrivateIdentity, String] {
  let prefix = b"\x30\x81\x87\x02\x01\x00\x30\x13\x06\x07\x2a\x86\x48\xce\x3d\x02\x01\x06\x08\x2a\x86\x48\xce\x3d\x03\x01\x07\x04\x6d\x30\x6b\x02\x01\x01\x04\x20"
  if key_der.length() != 138 ||
    copy_range(key_der, 0, prefix.length()) != prefix {
    return Err("unsupported P-256 private key encoding")
  }
  let scalar = copy_range(key_der, prefix.length(), prefix.length() + 32)
  let point = match p256_public(scalar) {
    Ok(v) => v
    Err(e) => return Err(e)
  }
  let spki = b"\x30\x59\x30\x13\x06\x07\x2a\x86\x48\xce\x3d\x02\x01\x06\x08\x2a\x86\x48\xce\x3d\x03\x01\x07\x03\x42\x00" +
    point
  if !constant_equal(cert.public_key, spki) {
    return Err("private key does not match certificate")
  }
  Ok({ cert, private_scalar: scalar, })
}

///|
pub fn PrivateIdentity::certificate(
  self : PrivateIdentity,
) -> PublicCertificate {
  self.cert
}

///|
fn encode_der_integer(out : Array[Byte], raw : BytesView) -> Unit {
  let mut start = 0
  while start < raw.length() - 1 && raw[start] == b'\x00' {
    start += 1
  }
  let pad = (raw[start].to_int() & 128) != 0
  out.push(b'\x02')
  out.push((raw.length() - start + (if pad { 1 } else { 0 })).to_byte())
  if pad {
    out.push(b'\x00')
  }
  for i = start; i < raw.length(); i = i + 1 {
    out.push(raw[i])
  }
}

///|
/// Sign a connection authentication token with the local certificate key.
pub fn PrivateIdentity::sign(
  self : PrivateIdentity,
  auth_secret : Bytes,
  role : Int32,
) -> Result[Bytes, String] {
  if auth_secret.length() != 32 || (role != 1 && role != 2) {
    return Err("invalid signing context")
  }
  let key = @ecdsa.PrivateKey::new(self.private_scalar[:]) catch {
    _ => return Err("invalid private key")
  }
  let message = Bytes::from_array([role.to_byte()]) + auth_secret
  let signature = key.sign(message[:])
  if signature.length() != 64 {
    return Err("invalid ECDSA signature")
  }
  let body : Array[Byte] = []
  encode_der_integer(body, signature[:32])
  encode_der_integer(body, signature[32:])
  let result : Array[Byte] = [b'\x30', body.length().to_byte()]
  for byte in body {
    result.push(byte)
  }
  Ok(Bytes::from_array(result))
}

///|
/// Return a secret proof for the peer's advertised certificate.
pub fn certificate_secret_proof(
  cert : PublicCertificate,
  auth_secret : Bytes,
) -> Result[Bytes, String] {
  if cert.authenticity_key.length() != 32 || auth_secret.length() != 32 {
    return Err("invalid secret proof context")
  }
  Ok(@crypto.hkdf_sha256(cert.authenticity_key, auth_secret, b"", 6))
}
