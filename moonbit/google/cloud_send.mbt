///|
priv struct UploadFile {
  file : @fs.File
  metadata : @core.CloudAttachment
}

///|
fn random_file_id() -> String raise {
  let random = @seed.bytes(16, @random.source)
  let hex = b"0123456789abcdef"
  let result = StringBuilder()
  for b in random {
    let n = b.to_int()
    result.write_char(hex[n >> 4].to_int().unsafe_to_char())
    result.write_char(hex[n & 15].to_int().unsafe_to_char())
  }
  result.to_string()
}

///|
fn file_basename(path : String) -> String {
  let mut name = ""
  for part in path.split("/") {
    name = part.to_owned()
  }
  name
}

///|
fn encrypt_small(
  data : Bytes,
  key : Bytes,
  id : String,
  label : Bytes,
) -> Bytes raise {
  let salt = @seed.bytes(32, @random.source)
  let prefix = @seed.bytes(7, @random.source)
  match
    @core.cloud_encrypt_attachment(
      data,
      key,
      @utf8.encode(id),
      label,
      4096,
      salt,
      prefix,
    ) {
    Ok(value) => value
    Err(e) => raise GoogleError(e)
  }
}

///|
async fn encrypt_file(
  file : @fs.File,
  size : UInt64,
  key : Bytes,
  file_id : String,
  output : @fs.File,
) -> UInt64 {
  let salt = @seed.bytes(32, @random.source)
  let prefix = @seed.bytes(7, @random.source)
  let encryptor = match
    @core.CloudEncryptor::new(
      key,
      @utf8.encode(file_id),
      b"fileEncryption",
      1048576,
      salt,
      prefix,
    ) {
    Ok(value) => value
    Err(e) => raise GoogleError(e)
  }
  let mut remaining = size
  let mut total = 0UL
  let mut first = true
  for ;; {
    let capacity = if first { 1048520 } else { 1048560 }
    let length = if remaining < capacity.to_uint64() {
      remaining.to_int()
    } else {
      capacity
    }
    let chunk = file.read_exactly(length)
    remaining -= length.to_uint64()
    let encrypted = match encryptor.segment(chunk, remaining == 0UL) {
      Ok(value) => value
      Err(e) => raise GoogleError(e)
    }
    output.write(encrypted)
    total += encrypted.length().to_uint64()
    if remaining == 0UL {
      break
    }
    first = false
  }
  if file.size().reinterpret_as_uint64() != size {
    raise GoogleError("file changed during transfer")
  }
  total
}

///|
async fn encrypt_file_to_path(
  item : UploadFile,
  key : Bytes,
  path : String,
) -> UInt64 {
  let output = @fs.create(path, allow_existing=false, permission=0o600)
  defer output.close()
  encrypt_file(item.file, item.metadata.size, key, item.metadata.id, output)
}

///|
async fn upload_encrypted(
  token : String,
  path : String,
  response_path : String,
) -> String {
  for byte in @utf8.encode(token) {
    let n = byte.to_int()
    if n <= 32 || n >= 127 || byte == b'"' || byte == b'\\' {
      raise GoogleError("invalid bearer token")
    }
  }
  @async.with_task_group() <| group => {
    let (input, writer) = @process.write_to_process()
    let task = group.spawn(() => {
      @process.collect_output(
        "curl",
        [
          "--silent",
          "--show-error",
          "--proto",
          "=https",
          "--connect-timeout",
          "10",
          "--speed-limit",
          "1",
          "--speed-time",
          "120",
          "--config",
          "-",
          "--data-binary",
          "@\{path}",
          "--output",
          response_path,
          "--write-out",
          "%{http_code}",
          "https://quickshare.usercontent.google.com/upload",
        ],
        stdin=input,
      )
    })
    writer.write(
      "header = \"Authorization: Bearer \{token}\"\nheader = \"X-Goog-Upload-Protocol: raw\"\nheader = \"Content-Type: application/octet-stream\"\n",
    )
    writer.close()
    let (status, output, _) = task.wait()
    if status != 0 {
      raise GoogleError("cloud upload failed (curl exit \{status})")
    }
    let http_code = output.text().trim().to_owned()
    if http_code != "200" && http_code != "201" {
      raise GoogleError("cloud upload failed (HTTP \{http_code})")
    }
    let response_file = @fs.open(response_path, mode=ReadOnly)
    defer response_file.close()
    if response_file.size() > 8192L {
      raise GoogleError("cloud upload response too large")
    }
    let location = response_file.read_all().text()
    if location is [.. "/blobstore/prod/", ..] {
      guard location is [.. "/blobstore/prod", .. rest] else {
        raise GoogleError("invalid cloud upload location")
      }
      rest.to_owned()
    } else {
      raise GoogleError("invalid cloud upload location")
    }
  }
}

///|
/// Create an encrypted cloud sharing for one or more files and return its link.
/// Files are streamed via owner-only temporary ciphertext files.
pub async fn cloud_send(access_token : String, paths : Array[String]) -> String {
  if access_token == "" || paths.is_empty() {
    raise GoogleError("access token and files required")
  }
  let identity = match @core.QrIdentity::generate() {
    Ok(v) => v
    Err(e) => raise GoogleError(e)
  }
  let key = identity.payload()
  let sharing_id = match @core.cloud_sharing_id(key) {
    Ok(v) => v
    Err(e) => raise GoogleError(e)
  }
  let sender_metadata = encrypt_small(
    @core.cloud_sender_metadata("OpenQuickShare"),
    key,
    sharing_id,
    b"senderMetadataEncryption",
  )
  let files : Array[UploadFile] = []
  let attachments : Array[@core.CloudAttachment] = []
  let names : Array[String] = []
  defer (for item in files {
    item.file.close()
  })
  for path in paths {
    let name = file_basename(path)
    if name == "" || name == "." || name == ".." {
      raise GoogleError("invalid file name")
    }
    for existing in names {
      if existing == name {
        raise GoogleError("duplicate file name")
      }
    }
    names.push(name)
    let file = @fs.open(path, mode=ReadOnly)
    if file.kind() != @fs.Regular {
      file.close()
      raise GoogleError("expected a regular file")
    }
    let length = file.size()
    if length < 0L {
      file.close()
      raise GoogleError("invalid file size")
    }
    if length == 0L {
      file.close()
      raise GoogleError("Google cloud sharing rejected empty files")
    }
    let id = random_file_id()
    let mime = "application/octet-stream"
    let size = length.reinterpret_as_uint64()
    let metadata = encrypt_small(
      @core.cloud_metadata(name, size, mime),
      key,
      id,
      b"fileMetadataEncryption",
    )
    let attachment : @core.CloudAttachment = {
      id,
      size,
      mime,
      encrypted_metadata: metadata,
    }
    files.push({ file, metadata: attachment, })
    attachments.push(attachment)
  }
  let request = match
    @core.cloud_create_request(sharing_id, sender_metadata, attachments) {
    Ok(v) => v
    Err(e) => raise GoogleError(e)
  }
  ignore(
    grpc_call(
      "nearbysharing-pa.googleapis.com",
      "location.nearby.sharing.v1.NearbySharingService",
      "CreateSharing",
      access_token,
      request,
      Some(sharing_id),
    ),
  )
  errdefer @async.protect_from_cancel(() => {
    ignore(
      grpc_call(
        "nearbysharing-pa.googleapis.com",
        "location.nearby.sharing.v1.NearbySharingService",
        "CancelSharing",
        access_token,
        @core.cloud_cancel_request(sharing_id),
        Some(sharing_id),
      ),
    ) catch {
      _ => ()
    }
  })
  let dir = @fs.tmpdir(prefix="oqs-cloud-")
  let encrypted_path = "\{dir}/attachment"
  let response_path = "\{dir}/upload-response"
  @async.with_task_group() <| group => {
    group.add_defer(() => {
      @async.protect_from_cancel(() => {
        @fs.remove(encrypted_path) catch {
          _ => ()
        }
        @fs.remove(response_path) catch {
          _ => ()
        }
        @fs.rmdir(dir) catch {
          _ => ()
        }
      })
    })
    for item in files {
      let encrypted_size = encrypt_file_to_path(item, key, encrypted_path)
      let location = upload_encrypted(
        access_token, encrypted_path, response_path,
      )
      let update = @core.cloud_update_upload_request(
        sharing_id,
        item.metadata.id,
        location,
        encrypted_size,
      )
      ignore(
        grpc_call(
          "nearbysharing-pa.googleapis.com",
          "location.nearby.sharing.v1.NearbySharingService",
          "UpdateSharingUploads",
          access_token,
          update,
          Some(sharing_id),
        ),
      )
      @fs.remove(encrypted_path)
      @fs.remove(response_path)
    }
  }
  identity.link()
}
