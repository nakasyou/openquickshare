///|
/// Copy a bounded range without retaining the original buffer.
fn copy_range(input : Bytes, start : Int32, end : Int32) -> Bytes {
  let out : Array[Byte] = []
  for i = start; i < end; i = i + 1 {
    out.push(input[i])
  }
  Bytes::from_array(out)
}

///|
/// Return the Nearby Sharing endpoint information in a BLE advertisement.
pub fn ble_endpoint_info(data : Bytes) -> Bytes? {
  if data.length() >= 17 &&
    data[0] == b'\x48' &&
    data[1] == b'\xfc' &&
    data[2] == b'\x9f' &&
    data[3] == b'\x5e' {
    let size = (data[4].to_int() << 24) |
      (data[5].to_int() << 16) |
      (data[6].to_int() << 8) |
      data[7].to_int()
    if size < 9 || size > data.length() - 8 {
      return None
    }
    if data[9] != b'\xfc' || data[10] != b'\x9f' || data[11] != b'\x5e' {
      return None
    }
    let len = data[16].to_int()
    if len > size - 9 {
      return None
    }
    return Some(copy_range(data, 17, 17 + len))
  }
  if data.length() >= 8 && data[0] == b'\x4a' && data[2] == b'\x23' {
    let len = data[7].to_int()
    if len > data.length() - 8 {
      return None
    }
    return Some(copy_range(data, 8, 8 + len))
  }
  None
}

///|
/// Read the four-byte Nearby endpoint ID from a valid BLE advertisement.
pub fn ble_endpoint_id(data : Bytes) -> Bytes? {
  if ble_endpoint_info(data) is None {
    return None
  }
  if data[0] == b'\x48' {
    Some(copy_range(data, 12, 16))
  } else if data[0] == b'\x4a' {
    Some(copy_range(data, 3, 7))
  } else {
    None
  }
}

///|
/// Authenticate the QR token in Nearby Sharing endpoint information.
pub fn qr_advertisement_matches(qr_payload : Bytes, endpoint : Bytes) -> Bool {
  if qr_payload.length() != 35 || endpoint.length() < 17 {
    return false
  }
  let header = endpoint[0].to_int()
  if header >> 5 > 1 {
    return false
  }
  let mut pos = 17
  if (header & 0x10) == 0 {
    if pos >= endpoint.length() {
      return false
    }
    let len = endpoint[pos].to_int()
    pos += 1
    if len < 1 || len > 32 || len > endpoint.length() - pos {
      return false
    }
    pos += len
  }
  let mut token : Bytes? = None
  while pos < endpoint.length() {
    if endpoint.length() - pos < 2 {
      return false
    }
    let kind = endpoint[pos].to_int()
    let len = endpoint[pos + 1].to_int()
    pos += 2
    if len > endpoint.length() - pos {
      return false
    }
    if kind == 1 {
      if token is Some(_) {
        return false
      }
      token = Some(copy_range(endpoint, pos, pos + len))
    }
    pos += len
  }
  guard token is Some(value) else { return false }
  let context = @crypto.hkdf_sha256(b"", qr_payload, b"advertisingContext", 16)
  if value == context {
    return true
  }
  if value.length() < 28 {
    return false
  }
  let key = @crypto.hkdf_sha256(b"", qr_payload, b"encryptionKey", 16)
  let iv = copy_range(value, 0, 12)
  let ciphertext = copy_range(value, 12, value.length() - 16)
  let tag = copy_range(value, value.length() - 16, value.length())
  match @crypto.aes_gcm_decrypt(ciphertext, key, iv, context, tag) {
    Ok(_) => true
    Err(_) => false
  }
}

///|
/// Verify the QR receiver MAC bound to a UKEY2 authentication token.
pub fn qr_verify_receiver(
  qr_payload : Bytes,
  auth_token : Bytes,
  mac : Bytes,
) -> Bool {
  if qr_payload.length() != 35 || auth_token.length() == 0 || mac.length() != 16 {
    return false
  }
  let key = @crypto.hkdf_sha256(b"", qr_payload, b"authKey", 16)
  let digest = @crypto.hmac_sha256(key, auth_token)
  let mut difference = 0
  for i = 0; i < 16; i = i + 1 {
    difference = difference | (digest[i].to_int() ^ mac[i].to_int())
  }
  difference == 0
}

///|
/// Return the numeric confirmation PIN for a 32-byte UKEY2 secret.
pub fn confirmation_pin(auth_secret : Bytes) -> Int32? {
  if auth_secret.length() != 32 {
    return None
  }
  let mut value = 0
  let mut multiplier = 1
  for byte in auth_secret {
    let signed = if byte.to_int() < 128 {
      byte.to_int()
    } else {
      byte.to_int() - 256
    }
    value = (value + signed * multiplier) % 9973
    multiplier = multiplier * 31 % 9973
  }
  Some(if value < 0 { -value } else { value })
}

///|
/// Decrypt a Google Quick Share AES-GCM-HKDF attachment held in memory.
/// The caller must supply the original file ID and the protocol's key label.
pub fn cloud_decrypt_attachment(
  input : Bytes,
  sharing_key : Bytes,
  file_id : Bytes,
  label : Bytes,
  segment_size : Int32,
) -> Result[Bytes, String] {
  if (sharing_key.length() != 32 && sharing_key.length() != 35) ||
    file_id.length() == 0 ||
    segment_size < 57 {
    return Err("invalid cloud decryption parameters")
  }
  if input.length() < 56 || input[0] != b'\x28' {
    return Err("invalid or truncated cloud encryption header")
  }
  let salt = copy_range(input, 1, 33)
  let prefix = copy_range(input, 33, 40)
  let key = @crypto.hkdf_sha256(b"", sharing_key, label, 32)
  let aes_key = @crypto.hkdf_sha256(salt, key, file_id, 32)
  let output : Array[Byte] = []
  let mut offset = 40
  let mut capacity = segment_size - 40
  let mut index = 0
  while offset < input.length() {
    let size = if input.length() - offset < capacity {
      input.length() - offset
    } else {
      capacity
    }
    if size < 16 {
      return Err("truncated encrypted segment")
    }
    let last = offset + size == input.length()
    let nonce : Array[Byte] = []
    for b in prefix {
      nonce.push(b)
    }
    nonce.push(((index >> 24) & 255).to_byte())
    nonce.push(((index >> 16) & 255).to_byte())
    nonce.push(((index >> 8) & 255).to_byte())
    nonce.push((index & 255).to_byte())
    nonce.push(if last { b'\x01' } else { b'\x00' })
    let ciphertext = copy_range(input, offset, offset + size - 16)
    let tag = copy_range(input, offset + size - 16, offset + size)
    match
      @crypto.aes_gcm_decrypt(
        ciphertext,
        aes_key,
        Bytes::from_array(nonce),
        b"",
        tag,
      ) {
      Ok(data) =>
        for b in data {
          output.push(b)
        }
      Err(_) => return Err("cloud authentication failed")
    }
    offset += size
    capacity = segment_size
    index += 1
  }
  Ok(Bytes::from_array(output))
}

///|
/// Encrypt a cloud attachment using caller-supplied cryptographically random
/// 32-byte salt and 7-byte nonce prefix. Never reuse these for the same key.
pub fn cloud_encrypt_attachment(
  plaintext : Bytes,
  sharing_key : Bytes,
  file_id : Bytes,
  label : Bytes,
  segment_size : Int32,
  salt : Bytes,
  prefix : Bytes,
) -> Result[Bytes, String] {
  if (sharing_key.length() != 32 && sharing_key.length() != 35) ||
    file_id.length() == 0 ||
    segment_size < 57 ||
    salt.length() != 32 ||
    prefix.length() != 7 {
    return Err("invalid cloud encryption parameters")
  }
  let key = @crypto.hkdf_sha256(b"", sharing_key, label, 32)
  let aes_key = @crypto.hkdf_sha256(salt, key, file_id, 32)
  let output : Array[Byte] = [b'\x28']
  for b in salt {
    output.push(b)
  }
  for b in prefix {
    output.push(b)
  }
  let mut offset = 0
  let mut capacity = segment_size - 56
  let mut index = 0
  while true {
    let size = if plaintext.length() - offset < capacity {
      plaintext.length() - offset
    } else {
      capacity
    }
    let last = offset + size == plaintext.length()
    let nonce : Array[Byte] = []
    for b in prefix {
      nonce.push(b)
    }
    nonce.push(((index >> 24) & 255).to_byte())
    nonce.push(((index >> 16) & 255).to_byte())
    nonce.push(((index >> 8) & 255).to_byte())
    nonce.push((index & 255).to_byte())
    nonce.push(if last { b'\x01' } else { b'\x00' })
    let data = copy_range(plaintext, offset, offset + size)
    let encrypted = @crypto.aes_gcm_encrypt(
      data,
      aes_key,
      Bytes::from_array(nonce),
      b"",
    )
    for b in encrypted.ct {
      output.push(b)
    }
    for b in encrypted.tag {
      output.push(b)
    }
    offset += size
    capacity = segment_size - 16
    index += 1
    if last {
      break
    }
  }
  Ok(Bytes::from_array(output))
}
