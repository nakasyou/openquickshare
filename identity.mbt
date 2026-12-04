///|
pub(all) struct SharedCertificate {
  id : UInt64
  data : Bytes
  expires : UInt64
}

///|
/// Build an Identity QuerySharedCredentials request.
pub fn query_credentials_request(page_token : String) -> Bytes {
  let out : Array[Byte] = []
  append_bytes_field(out, 1, b"devices/self")
  append_number_field(out, 2, 100UL)
  if page_token != "" {
    append_bytes_field(out, 3, @utf8.encode(page_token))
  }
  Bytes::from_array(out)
}

///|
/// Decode a credentials page and validate public certificate identity fields.
pub fn parse_credentials_page(
  data : Bytes,
) -> Result[(Array[SharedCertificate], String), String] {
  let fields = match decode_fields(data) {
    Ok(v) => v
    Err(e) => return Err(e)
  }
  let records : Array[SharedCertificate] = []
  for field in fields {
    if field.number == 1 && field.wire == 2 {
      let item = match decode_fields(field.bytes_value) {
        Ok(v) => v
        Err(e) => return Err(e)
      }
      if field_number(item, 2) != Some(1UL) {
        continue
      }
      guard field_bytes(item, 3) is Some(cert) else {
        return Err("missing shared certificate")
      }
      let cert_fields = match decode_fields(cert) {
        Ok(v) => v
        Err(e) => return Err(e)
      }
      guard field_bytes(cert_fields, 1) is Some(secret_id) &&
        secret_id.length() > 0 &&
        field_bytes(cert_fields, 3) is Some(public_key) &&
        public_key.length() > 0 else {
        return Err("invalid public certificate")
      }
      let expires = match field_bytes(item, 5) {
        Some(timestamp) => {
          let tf = match decode_fields(timestamp) {
            Ok(v) => v
            Err(e) => return Err(e)
          }
          field_number(tf, 1).unwrap_or(0UL)
        }
        None => 0UL
      }
      records.push({
        id: field_number(item, 1).unwrap_or(0UL),
        data: cert,
        expires,
      })
    }
  }
  let token = match field_bytes(fields, 2) {
    Some(bytes) =>
      @utf8.decode(bytes) catch {
        _ => return Err("invalid page token")
      }
    None => ""
  }
  Ok((records, token))
}

///|
/// Parse the account identifier and capabilities from GetAccountInfo.
pub fn parse_account_info(
  data : Bytes,
) -> Result[(String, Array[UInt64]), String] {
  let outer = match decode_fields(data) {
    Ok(v) => v
    Err(e) => return Err(e)
  }
  guard field_bytes(outer, 1) is Some(info) else {
    return Err("missing account info")
  }
  let fields = match decode_fields(info) {
    Ok(v) => v
    Err(e) => return Err(e)
  }
  let id = match field_bytes(fields, 1) {
    Some(value) =>
      @utf8.decode(value) catch {
        _ => return Err("invalid account identifier")
      }
    None => ""
  }
  let capabilities : Array[UInt64] = []
  for field in fields {
    if field.number == 2 && field.wire == 0 {
      capabilities.push(field.number_value)
    }
    if field.number == 2 && field.wire == 2 {
      let mut pos = 0
      while pos < field.bytes_value.length() {
        let (value, next) = match read_varint(field.bytes_value, pos) {
          Ok(v) => v
          Err(e) => return Err(e)
        }
        capabilities.push(value)
        pos = next
      }
    }
  }
  Ok((id, capabilities))
}

///|
pub(all) struct IdentityCredential {
  id : UInt64
  certificate : Bytes
  expires : UInt64
}

///|
/// Build PublishDevice from validated certificate records.
pub fn publish_device_request(
  device_id : String,
  name : String,
  credentials : Array[IdentityCredential],
) -> Result[Bytes, String] {
  if device_id.length() != 32 || name == "" || credentials.is_empty() {
    return Err("invalid device identity")
  }
  for byte in @utf8.encode(device_id) {
    let n = byte.to_int()
    if !((n >= 48 && n <= 57) || (n >= 97 && n <= 102)) {
      return Err("invalid device ID")
    }
  }
  let group : Array[Byte] = []
  append_number_field(group, 1, 1UL)
  for credential in credentials {
    if credential.expires == 0UL || credential.certificate.length() == 0 {
      return Err("invalid identity credential")
    }
    let timestamp : Array[Byte] = []
    append_number_field(timestamp, 1, credential.expires)
    let shared : Array[Byte] = []
    append_number_field(shared, 1, credential.id)
    append_number_field(shared, 2, 1UL)
    append_bytes_field(shared, 3, credential.certificate)
    append_bytes_field(shared, 5, Bytes::from_array(timestamp))
    append_bytes_field(group, 2, Bytes::from_array(shared))
  }
  let device : Array[Byte] = []
  append_bytes_field(device, 1, @utf8.encode("devices/" + device_id))
  append_bytes_field(device, 2, @utf8.encode(name))
  append_number_field(device, 3, 1UL)
  append_bytes_field(device, 4, Bytes::from_array(group))
  let request : Array[Byte] = []
  append_bytes_field(request, 1, Bytes::from_array(device))
  Ok(Bytes::from_array(request))
}
