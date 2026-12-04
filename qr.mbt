///|
/// A private, ephemeral QR key for one nearby sharing session.
pub struct QrIdentity {
  private_key : Bytes
  payload : Bytes
}

///|
/// Construct an identity from a valid P-256 scalar. Keep the scalar secret.
pub fn QrIdentity::from_private(
  private_key : Bytes,
) -> Result[QrIdentity, String] {
  let point = match p256_public(private_key) {
    Ok(v) => v
    Err(e) => return Err(e)
  }
  if point.length() != 65 || point[0] != b'\x04' {
    return Err("invalid P-256 public key")
  }
  let payload : Array[Byte] = [
    b'\x00',
    b'\x00',
    if (point[64].to_int() & 1) == 0 {
      b'\x02'
    } else {
      b'\x03'
    },
  ]
  for i = 1; i <= 32; i = i + 1 {
    payload.push(point[i])
  }
  Ok({ private_key, payload: Bytes::from_array(payload), })
}

///|
pub fn QrIdentity::generate() -> Result[QrIdentity, String] {
  match p256_generate() {
    Ok(v) => QrIdentity::from_private(v)
    Err(e) => Err(e)
  }
}

///|
pub fn QrIdentity::payload(self : QrIdentity) -> Bytes {
  self.payload
}

///|
/// A nearby link containing the public QR payload, not the private scalar.
pub fn QrIdentity::link(self : QrIdentity) -> String {
  "https://quickshare.google/qrcode#key=" +
  @base64.encode(self.payload[:], kind=Url, padding=false)
}

///|
/// Sign a UKEY2 authentication token in fixed-width P-256 ECDSA r || s form.
pub fn QrIdentity::sign_handshake(
  self : QrIdentity,
  auth_token : Bytes,
) -> Result[Bytes, String] {
  if auth_token.length() == 0 {
    return Err("authentication token is required")
  }
  let private_key = @ecdsa.PrivateKey::new(self.private_key[:]) catch {
    _ => return Err("invalid signing key")
  }
  Ok(private_key.sign(auth_token[:]))
}

///|
pub fn QrIdentity::matches_advertisement(
  self : QrIdentity,
  endpoint_info : Bytes,
) -> Bool {
  qr_advertisement_matches(self.payload, endpoint_info)
}

///|
pub fn QrIdentity::verify_receiver(
  self : QrIdentity,
  auth_token : Bytes,
  mac : Bytes,
) -> Bool {
  qr_verify_receiver(self.payload, auth_token, mac)
}
