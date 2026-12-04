///|
pub(all) struct CloudAttachment {
  id : String
  size : UInt64
  mime : String
  encrypted_metadata : Bytes
}

///|
pub fn cloud_sharing_id(key : Bytes) -> Result[String, String] {
  if key.length() != 32 && key.length() != 35 {
    return Err("invalid sharing key")
  }
  let id = @crypto.hkdf_sha256(b"", key, b"cloudSharingId", 32)
  Ok(@base64.encode(id[:], kind=Url, padding=false))
}

///|
pub fn cloud_metadata(name : String, size : UInt64, mime : String) -> Bytes {
  let metadata : Array[Byte] = []
  append_bytes_field(metadata, 1, @utf8.encode(name))
  append_number_field(metadata, 4, size)
  append_bytes_field(metadata, 5, @utf8.encode(mime))
  let wrapper : Array[Byte] = []
  append_bytes_field(wrapper, 1, Bytes::from_array(metadata))
  Bytes::from_array(wrapper)
}

///|
pub fn cloud_create_request(
  id : String,
  sender_metadata : Bytes,
  files : Array[CloudAttachment],
) -> Result[Bytes, String] {
  if id == "" || files.is_empty() {
    return Err("empty cloud sharing")
  }
  let sharing : Array[Byte] = []
  append_bytes_field(sharing, 1, @utf8.encode(id))
  for file in files {
    if file.id == "" || file.size > 9223372036854775807UL {
      return Err("invalid cloud attachment")
    }
    let item : Array[Byte] = []
    append_bytes_field(item, 1, @utf8.encode(file.id))
    append_number_field(item, 3, file.size)
    append_bytes_field(item, 8, file.encrypted_metadata)
    append_number_field(item, 9, 1UL)
    append_bytes_field(item, 10, @utf8.encode(file.mime))
    append_bytes_field(sharing, 2, Bytes::from_array(item))
  }
  append_bytes_field(sharing, 6, sender_metadata)
  let request : Array[Byte] = []
  append_bytes_field(request, 1, Bytes::from_array(sharing))
  Ok(Bytes::from_array(request))
}

///|
pub fn cloud_update_upload_request(
  sharing_id : String,
  file_id : String,
  location : String,
  encrypted_size : UInt64,
) -> Bytes {
  let descriptor : Array[Byte] = []
  append_bytes_field(descriptor, 1, @utf8.encode(file_id))
  append_bytes_field(descriptor, 2, @utf8.encode(location))
  append_number_field(descriptor, 3, encrypted_size)
  let request : Array[Byte] = []
  append_bytes_field(request, 1, Bytes::from_array(descriptor))
  append_bytes_field(request, 2, @utf8.encode(sharing_id))
  Bytes::from_array(request)
}

///|
pub fn cloud_cancel_request(sharing_id : String) -> Bytes {
  let request : Array[Byte] = []
  append_bytes_field(request, 1, @utf8.encode(sharing_id))
  Bytes::from_array(request)
}

///|
pub fn cloud_sender_metadata(name : String) -> Bytes {
  let data : Array[Byte] = []
  append_bytes_field(data, 1, @utf8.encode(name))
  Bytes::from_array(data)
}

///|
pub(all) struct CloudDownload {
  id : String
  name : String
  url : String
  size : UInt64
}

///|
/// Parse the exact Quick Share link format and recover its sharing key.
pub fn cloud_key_from_link(link : String) -> Result[Bytes, String] {
  guard link is [.. "https://quickshare.google/qrcode#key=", .. encoded] else {
    return Err("invalid Quick Share link")
  }
  if encoded.is_empty() {
    return Err("missing sharing key")
  }
  for byte in @utf8.encode(encoded) {
    let n = byte.to_int()
    if !((n >= 48 && n <= 57) ||
      (n >= 65 && n <= 90) ||
      (n >= 97 && n <= 122) ||
      n == 45 ||
      n == 95) {
      return Err("invalid sharing key encoding")
    }
  }
  let key = @base64.decode(encoded, kind=Url) catch {
    _ => return Err("invalid sharing key encoding")
  }
  if key.length() != 32 && key.length() != 35 {
    return Err("invalid sharing key length")
  }
  Ok(key)
}

///|
pub fn cloud_register_request(
  sharing_id : String,
  receiver_id : String,
  encrypted_metadata : Bytes,
) -> Bytes {
  let receiver : Array[Byte] = []
  append_bytes_field(receiver, 1, @utf8.encode(receiver_id))
  append_bytes_field(receiver, 5, encrypted_metadata)
  let request : Array[Byte] = []
  append_bytes_field(request, 1, @utf8.encode(sharing_id))
  append_bytes_field(request, 3, Bytes::from_array(receiver))
  Bytes::from_array(request)
}

///|
pub fn cloud_find_request(sharing_id : String, receiver_id : String) -> Bytes {
  let request : Array[Byte] = []
  append_bytes_field(request, 1, @utf8.encode(sharing_id))
  append_bytes_field(request, 2, @utf8.encode(receiver_id))
  Bytes::from_array(request)
}

///|
/// Parse a RegisterReceiver (field 4) or FindSharing (field 1) response.
/// None means uploads are not yet ready.
pub fn cloud_parse_downloads(
  response : Bytes,
  field_number_id : Int32,
  key : Bytes,
) -> Result[Array[CloudDownload]?, String] {
  if field_number_id != 1 && field_number_id != 4 {
    return Err("invalid sharing response type")
  }
  let outer = match decode_fields(response) {
    Ok(v) => v
    Err(e) => return Err(e)
  }
  let mut message : Bytes? = None
  for field in outer {
    if field.number == field_number_id && field.wire == 2 {
      if message is Some(_) {
        return Err("ambiguous sharing response")
      }
      message = Some(field.bytes_value)
    }
  }
  guard message is Some(sharing) else { return Ok(None) }
  let fields = match decode_fields(sharing) {
    Ok(v) => v
    Err(e) => return Err(e)
  }
  let files : Array[CloudDownload] = []
  for field in fields {
    if field.number != 2 || field.wire != 2 {
      continue
    }
    let item = match decode_fields(field.bytes_value) {
      Ok(v) => v
      Err(e) => return Err(e)
    }
    guard field_bytes(item, 7) is Some(url_bytes) && url_bytes.length() > 0 else {
      return Ok(None)
    }
    guard field_bytes(item, 1) is Some(id_bytes) &&
      field_bytes(item, 8) is Some(encrypted_metadata) &&
      field_number(item, 3) is Some(size) else {
      return Err("invalid cloud attachment")
    }
    if size > 9223372036854775807UL {
      return Err("invalid cloud attachment size")
    }
    let id = @utf8.decode(id_bytes) catch {
      _ => return Err("invalid cloud file ID")
    }
    let url = @utf8.decode(url_bytes) catch {
      _ => return Err("invalid cloud download URL")
    }
    if id == "" ||
      !url.has_prefix("https://contribution.usercontent.google.com/") ||
      url.contains("\u{0}") ||
      url.contains("\r") ||
      url.contains("\n") {
      return Err("untrusted cloud download URL")
    }
    let decrypted = match
      cloud_decrypt_attachment(
        encrypted_metadata, key, id_bytes, b"fileMetadataEncryption", 4096,
      ) {
      Ok(v) => v
      Err(e) => return Err(e)
    }
    let wrapper = match decode_fields(decrypted) {
      Ok(v) => v
      Err(e) => return Err(e)
    }
    guard field_bytes(wrapper, 1) is Some(metadata) else {
      return Err("missing cloud file metadata")
    }
    let meta = match decode_fields(metadata) {
      Ok(v) => v
      Err(e) => return Err(e)
    }
    guard field_bytes(meta, 1) is Some(name_bytes) else {
      return Err("missing cloud filename")
    }
    let name = @utf8.decode(name_bytes) catch {
      _ => return Err("invalid cloud filename")
    }
    if name == "" ||
      name == "." ||
      name == ".." ||
      name.contains("/") ||
      name.contains("\\") ||
      name.contains("\u{0}") {
      return Err("unsafe cloud filename")
    }
    for existing in files {
      if existing.name == name || existing.id == id {
        return Err("duplicate cloud file name or ID")
      }
    }
    files.push({ id, name, url, size, })
  }
  if files.is_empty() {
    Ok(None)
  } else {
    Ok(Some(files))
  }
}
