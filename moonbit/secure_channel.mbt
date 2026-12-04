///|
/// Derive the client and server UKEY2 channel keys from the ECDH secret.
pub fn directional_keys(
  shared_secret : Bytes,
  client_init : Bytes,
  server_init : Bytes,
) -> (Bytes, Bytes) {
  let transcript : Array[Byte] = []
  for b in client_init {
    transcript.push(b)
  }
  for b in server_init {
    transcript.push(b)
  }
  let next = @crypto.hkdf_sha256(
    b"UKEY2 v1 next",
    @crypto.sha256(shared_secret),
    Bytes::from_array(transcript),
    32,
  )
  let salt = b"\x82\xaa\x55\xa0\xd3\x97\xf8\x83\x46\xca\x1c\xee\x8d\x39\x09\xb9\x5f\x13\xfa\x7d\xeb\x1d\x4a\xb3\x83\x76\xb8\x25\x6d\xa8\x55\x10"
  (
    @crypto.hkdf_sha256(salt, next, b"client", 32),
    @crypto.hkdf_sha256(salt, next, b"server", 32),
  )
}

///|
fn channel_keys(master : Bytes) -> (Bytes, Bytes) {
  let salt = b"\xbf\x9d\x2a\x53\xc6\x36\x16\xd7\x5d\xb0\xa7\x16\x5b\x91\xc1\xef\x73\xe5\x37\xf2\x42\x74\x05\xfa\x23\x61\x0a\x4b\xe6\x57\x64\x2e"
  (
    @crypto.hkdf_sha256(salt, master, b"ENC:2", 32),
    @crypto.hkdf_sha256(salt, master, b"SIG:1", 32),
  )
}

///|
/// Encrypt a SecureMessage. The caller must supply a fresh random IV.
pub fn secure_encrypt(
  master : Bytes,
  plaintext : Bytes,
  iv : Bytes,
) -> Result[Bytes, String] {
  if master.length() != 32 || iv.length() != 16 {
    return Err("invalid key or IV")
  }
  let (enc_key, sig_key) = channel_keys(master)
  let iv_and_cipher = @crypto.aes_encrypt_cbc(plaintext, enc_key, iv)
  let body = copy_range(iv_and_cipher, 16, iv_and_cipher.length())
  let header : Array[Byte] = [b'\x08', b'\x01', b'\x10', b'\x02']
  append_bytes_field(header, 5, iv)
  append_bytes_field(header, 6, b"\x08\x0d\x10\x01")
  let inner : Array[Byte] = []
  append_bytes_field(inner, 1, Bytes::from_array(header))
  append_bytes_field(inner, 2, body)
  let inner_bytes = Bytes::from_array(inner)
  let signature = @crypto.hmac_sha256(sig_key, inner_bytes)
  let outer : Array[Byte] = []
  append_bytes_field(outer, 1, inner_bytes)
  append_bytes_field(outer, 2, signature)
  Ok(Bytes::from_array(outer))
}

///|
/// Authenticate before parsing and decrypting a SecureMessage.
pub fn secure_decrypt(master : Bytes, encoded : Bytes) -> Result[Bytes, String] {
  if master.length() != 32 {
    return Err("invalid key")
  }
  let fields = match decode_fields(encoded) {
    Ok(v) => v
    Err(e) => return Err(e)
  }
  guard field_bytes(fields, 1) is Some(inner_bytes) else {
    return Err("missing header and body")
  }
  guard field_bytes(fields, 2) is Some(signature) else {
    return Err("missing signature")
  }
  let (enc_key, sig_key) = channel_keys(master)
  let expected = @crypto.hmac_sha256(sig_key, inner_bytes)
  if signature.length() != expected.length() {
    return Err("invalid message authentication code")
  }
  let mut difference = 0
  for i = 0; i < expected.length(); i = i + 1 {
    difference = difference | (signature[i].to_int() ^ expected[i].to_int())
  }
  if difference != 0 {
    return Err("invalid message authentication code")
  }
  let inner = match decode_fields(inner_bytes) {
    Ok(v) => v
    Err(e) => return Err(e)
  }
  guard field_bytes(inner, 1) is Some(header_bytes) else {
    return Err("missing header")
  }
  guard field_bytes(inner, 2) is Some(body) else { return Err("missing body") }
  let header = match decode_fields(header_bytes) {
    Ok(v) => v
    Err(e) => return Err(e)
  }
  if field_number(header, 1) != Some(1UL) ||
    field_number(header, 2) != Some(2UL) {
    return Err("unsupported secure message header")
  }
  guard field_bytes(header, 5) is Some(iv) else { return Err("missing IV") }
  if iv.length() != 16 || field_bytes(header, 6) != Some(b"\x08\x0d\x10\x01") {
    return Err("invalid secure message header")
  }
  let data : Array[Byte] = []
  for b in iv {
    data.push(b)
  }
  for b in body {
    data.push(b)
  }
  @crypto.aes_decrypt_cbc_or(Bytes::from_array(data), enc_key, iv)
}
