///|
pub(all) struct GeneratedCredential {
  certificate : Bytes
  private_key : Bytes
  expires : UInt64
}

///|
/// Generate an independent self-share certificate from a trusted same-account
/// template. The caller supplies fresh OS-generated secrets for every call.
pub fn generate_identity_credential(
  template : PublicCertificate,
  name : Bytes,
  scalar : Bytes,
  secret : Bytes,
  metadata_key : Bytes,
  start : UInt64,
  end : UInt64,
) -> Result[GeneratedCredential, String] {
  if !template.self_share ||
    name.length() < 1 ||
    name.length() > 32 ||
    secret.length() != 32 ||
    metadata_key.length() != 14 ||
    start >= end ||
    end > 9223372036854775807UL {
    return Err("invalid identity generation parameters")
  }
  let _ = match certificate_account(template) {
    Ok(v) => v
    Err(e) => return Err(e)
  }
  let plaintext = match certificate_metadata(template) {
    Ok(v) => v
    Err(e) => return Err(e)
  }
  let fields = match decode_fields(plaintext) {
    Ok(v) => v
    Err(e) => return Err(e)
  }
  let metadata : Array[Byte] = []
  append_bytes_field(metadata, 1, name)
  for field in fields {
    if field.number == 1 || field.number == 4 {
      continue
    }
    if field.wire == 0 {
      append_number_field(metadata, field.number, field.number_value)
    } else if field.wire == 2 {
      append_bytes_field(metadata, field.number, field.bytes_value)
    } else if field.wire == 1 || field.wire == 5 {
      append_varint(metadata, (field.number * 8 + field.wire).to_uint64())
      for b in field.bytes_value {
        metadata.push(b)
      }
    } else {
      return Err("unsupported identity metadata")
    }
  }
  let point = match p256_public(scalar) {
    Ok(v) => v
    Err(e) => return Err(e)
  }
  let spki = b"\x30\x59\x30\x13\x06\x07\x2a\x86\x48\xce\x3d\x02\x01\x06\x08\x2a\x86\x48\xce\x3d\x03\x01\x07\x03\x42\x00" +
    point
  let private_key = b"\x30\x81\x87\x02\x01\x00\x30\x13\x06\x07\x2a\x86\x48\xce\x3d\x02\x01\x06\x08\x2a\x86\x48\xce\x3d\x03\x01\x07\x04\x6d\x30\x6b\x02\x01\x01\x04\x20" +
    scalar +
    b"\xa1\x44\x03\x42\x00" +
    point
  let metadata_encryption_key = @crypto.hkdf_sha256(b"", metadata_key, b"", 32)
  let metadata_nonce = @crypto.hkdf_sha256(b"", secret, b"", 12)
  let encrypted = @crypto.aes_gcm_encrypt(
    Bytes::from_array(metadata),
    metadata_encryption_key,
    metadata_nonce,
    b"",
  )
  let start_timestamp : Array[Byte] = []
  let end_timestamp : Array[Byte] = []
  append_number_field(start_timestamp, 1, start)
  append_number_field(end_timestamp, 1, end)
  let output : Array[Byte] = []
  append_bytes_field(output, 1, @crypto.sha256(secret))
  append_bytes_field(output, 2, secret)
  append_bytes_field(output, 3, spki)
  append_bytes_field(output, 4, Bytes::from_array(start_timestamp))
  append_bytes_field(output, 5, Bytes::from_array(end_timestamp))
  append_bytes_field(output, 7, metadata_key)
  append_bytes_field(output, 8, encrypted.ct + encrypted.tag)
  append_bytes_field(
    output,
    9,
    @crypto.hmac_sha256(Bytes::make(32, b'\x00'), metadata_key),
  )
  append_number_field(output, 10, 1UL)
  Ok({ certificate: Bytes::from_array(output), private_key, expires: end, })
}
