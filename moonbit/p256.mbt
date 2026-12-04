///|
/// Generate a fresh P-256 private scalar using the operating system RNG.
pub fn p256_generate() -> Result[Bytes, String] {
  let order = b"\xff\xff\xff\xff\x00\x00\x00\x00\xff\xff\xff\xff\xff\xff\xff\xff\xbc\xe6\xfa\xad\xa7\x17\x9e\x84\xf3\xb9\xca\xc2\xfc\x63\x25\x51"
  let scalar = @seed.scalar(order[:], @random.source) catch {
    _ => return Err("secure random generation failed")
  }
  Ok(scalar)
}

///|
/// Derive a SEC1 uncompressed P-256 public key from a valid private scalar.
pub fn p256_public(private_key : Bytes) -> Result[Bytes, String] {
  let point = @ecdh.public(private_key[:]) catch {
    _ => return Err("invalid P-256 private key")
  }
  Ok(point)
}

///|
/// Validate the peer point and compute the P-256 ECDH X coordinate.
pub fn p256_shared(
  private_key : Bytes,
  peer_public : Bytes,
) -> Result[Bytes, String] {
  if peer_public.length() != 65 || peer_public[0] != b'\x04' {
    return Err("invalid P-256 public key")
  }
  let secret = @ecdh.shared(private_key[:], peer_public[:]) catch {
    _ => return Err("invalid P-256 key or point")
  }
  Ok(secret)
}
