///|
/// Sequenced, authenticated Nearby device-to-device messages.
pub struct DeviceChannel {
  tx_key : Bytes
  rx_key : Bytes
  mut tx_sequence : Int32
  mut rx_sequence : Int32
}

///|
pub fn DeviceChannel::new(
  tx_key : Bytes,
  rx_key : Bytes,
) -> Result[DeviceChannel, String] {
  if tx_key.length() != 32 || rx_key.length() != 32 {
    return Err("invalid channel key")
  }
  Ok({ tx_key, rx_key, tx_sequence: 0, rx_sequence: 0, })
}

///|
/// The caller must provide a fresh, unpredictable 16-byte IV for every message.
pub fn DeviceChannel::encode(
  self : DeviceChannel,
  message : Bytes,
  iv : Bytes,
) -> Result[Bytes, String] {
  if self.tx_sequence == 2147483647 {
    return Err("sequence exhausted")
  }
  let next = self.tx_sequence + 1
  let data : Array[Byte] = []
  append_bytes_field(data, 1, message)
  append_varint(data, 16UL)
  append_varint(data, next.to_uint64())
  match secure_encrypt(self.tx_key, Bytes::from_array(data), iv) {
    Err(e) => Err(e)
    Ok(encoded) => {
      self.tx_sequence = next
      Ok(encoded)
    }
  }
}

///|
/// Reject messages that are duplicated, missing, or out of order.
pub fn DeviceChannel::decode(
  self : DeviceChannel,
  encoded : Bytes,
) -> Result[Bytes, String] {
  if self.rx_sequence == 2147483647 {
    return Err("sequence exhausted")
  }
  let plaintext = match secure_decrypt(self.rx_key, encoded) {
    Ok(v) => v
    Err(e) => return Err(e)
  }
  let fields = match decode_fields(plaintext) {
    Ok(v) => v
    Err(e) => return Err(e)
  }
  guard field_number(fields, 2) == Some((self.rx_sequence + 1).to_uint64()) else {
    return Err("invalid message sequence")
  }
  guard field_bytes(fields, 1) is Some(message) else {
    return Err("missing message")
  }
  self.rx_sequence += 1
  Ok(message)
}
