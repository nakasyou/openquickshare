///|
/// Streaming AES-GCM attachment encoder with a fresh per-file salt and nonce prefix.
pub struct CloudEncryptor {
  key : Bytes
  salt : Bytes
  prefix : Bytes
  segment_size : Int32
  mut index : UInt64
  mut finished : Bool
}

///|
pub fn CloudEncryptor::new(
  sharing_key : Bytes,
  file_id : Bytes,
  label : Bytes,
  segment_size : Int32,
  salt : Bytes,
  prefix : Bytes,
) -> Result[CloudEncryptor, String] {
  if (sharing_key.length() != 32 && sharing_key.length() != 35) ||
    file_id.length() == 0 ||
    segment_size < 57 ||
    salt.length() != 32 ||
    prefix.length() != 7 {
    return Err("invalid cloud encryption parameters")
  }
  let base_key = @crypto.hkdf_sha256(b"", sharing_key, label, 32)
  let key = @crypto.hkdf_sha256(salt, base_key, file_id, 32)
  Ok({ key, salt, prefix, segment_size, index: 0UL, finished: false, })
}

///|
/// Encrypt one segment. Nonfinal segments must fill their declared capacity.
pub fn CloudEncryptor::segment(
  self : CloudEncryptor,
  plaintext : Bytes,
  last : Bool,
) -> Result[Bytes, String] {
  if self.finished || self.index > 4294967295UL {
    return Err("cloud stream exhausted")
  }
  let capacity = self.segment_size - (if self.index == 0UL { 56 } else { 16 })
  if plaintext.length() > capacity || (!last && plaintext.length() != capacity) {
    return Err("invalid cloud segment size")
  }
  let nonce : Array[Byte] = []
  for b in self.prefix {
    nonce.push(b)
  }
  for shift in [24, 16, 8, 0] {
    nonce.push(((self.index >> shift) & 255UL).to_byte())
  }
  nonce.push(if last { b'\x01' } else { b'\x00' })
  let encrypted = @crypto.aes_gcm_encrypt(
    plaintext,
    self.key,
    Bytes::from_array(nonce),
    b"",
  )
  let out : Array[Byte] = []
  if self.index == 0UL {
    out.push(b'\x28')
    for b in self.salt {
      out.push(b)
    }
    for b in self.prefix {
      out.push(b)
    }
  }
  for b in encrypted.ct {
    out.push(b)
  }
  for b in encrypted.tag {
    out.push(b)
  }
  self.index += 1UL
  self.finished = last
  Ok(Bytes::from_array(out))
}

///|
/// Authenticated streaming AES-GCM attachment decoder.
pub struct CloudDecryptor {
  key : Bytes
  prefix : Bytes
  segment_size : Int32
  mut index : UInt64
  mut finished : Bool
}

///|
pub fn CloudDecryptor::new(
  sharing_key : Bytes,
  file_id : Bytes,
  label : Bytes,
  segment_size : Int32,
  header : Bytes,
) -> Result[CloudDecryptor, String] {
  if (sharing_key.length() != 32 && sharing_key.length() != 35) ||
    file_id.length() == 0 ||
    segment_size < 57 ||
    header.length() != 40 ||
    header[0] != b'\x28' {
    return Err("invalid cloud decryption parameters")
  }
  let salt = copy_range(header, 1, 33)
  let base = @crypto.hkdf_sha256(b"", sharing_key, label, 32)
  Ok({
    key: @crypto.hkdf_sha256(salt, base, file_id, 32),
    prefix: copy_range(header, 33, 40),
    segment_size,
    index: 0UL,
    finished: false,
  })
}

///|
/// Authenticate and decrypt a single ciphertext segment, including its tag.
pub fn CloudDecryptor::segment(
  self : CloudDecryptor,
  data : Bytes,
  last : Bool,
) -> Result[Bytes, String] {
  if self.finished || self.index > 4294967295UL {
    return Err("cloud stream exhausted")
  }
  let capacity = self.segment_size - (if self.index == 0UL { 40 } else { 0 })
  if data.length() < 16 ||
    data.length() > capacity ||
    (!last && data.length() != capacity) {
    return Err("invalid encrypted cloud segment size")
  }
  let nonce : Array[Byte] = []
  for b in self.prefix {
    nonce.push(b)
  }
  for shift in [24, 16, 8, 0] {
    nonce.push(((self.index >> shift) & 255UL).to_byte())
  }
  nonce.push(if last { b'\x01' } else { b'\x00' })
  let decrypted = match
    @crypto.aes_gcm_decrypt(
      copy_range(data, 0, data.length() - 16),
      self.key,
      Bytes::from_array(nonce),
      b"",
      copy_range(data, data.length() - 16, data.length()),
    ) {
    Ok(value) => value
    Err(_) => return Err("cloud authentication failed")
  }
  self.index += 1UL
  self.finished = last
  Ok(decrypted)
}
