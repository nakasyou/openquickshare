///|
fn receiver_uuid() -> String raise {
  let raw = random_file_id()
  "\{raw[:8]}-\{raw[8:12]}-4\{raw[13:16]}-8\{raw[17:20]}-\{raw[20:32]}"
}

///|
fn expected_ciphertext_size(size : UInt64) -> UInt64 raise {
  let first_capacity = 1048520UL
  let next_capacity = 1048560UL
  let extra = if size > first_capacity { size - first_capacity } else { 0UL }
  let segments = 1UL +
    extra / next_capacity +
    (if extra % next_capacity == 0UL { 0UL } else { 1UL })
  let overhead = 40UL + 16UL * segments
  if size > 9223372036854775807UL - overhead {
    raise GoogleError("cloud attachment is too large")
  }
  size + overhead
}

///|
async fn download_ciphertext(
  url : String,
  output_path : String,
  expected : UInt64,
) -> Unit {
  if !url.has_prefix("https://contribution.usercontent.google.com/") ||
    url.contains("\r") ||
    url.contains("\n") ||
    url.contains("\u{0}") {
    raise GoogleError("untrusted cloud download URL")
  }
  let (status, output, _) = @process.collect_output("curl", [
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
    "--max-filesize",
    expected.to_string(),
    "--output",
    output_path,
    "--write-out",
    "%{http_code}",
    url,
  ])
  if status != 0 {
    raise GoogleError("cloud download failed (curl exit \{status})")
  }
  if output.text().trim().to_owned() != "200" {
    raise GoogleError("cloud download failed with an HTTP error")
  }
}

///|
async fn decrypt_file(
  encrypted_path : String,
  output_path : String,
  sharing_key : Bytes,
  item : @core.CloudDownload,
) -> Unit {
  let source = @fs.open(encrypted_path, mode=ReadOnly)
  defer source.close()
  let total = source.size()
  if total < 0L ||
    total.reinterpret_as_uint64() != expected_ciphertext_size(item.size) {
    raise GoogleError("encrypted cloud attachment size mismatch")
  }
  let header = source.read_exactly(40)
  let decryptor = match
    @core.CloudDecryptor::new(
      sharing_key,
      @utf8.encode(item.id),
      b"fileEncryption",
      1048576,
      header,
    ) {
    Ok(v) => v
    Err(e) => raise GoogleError(e)
  }
  let output = @fs.create(output_path, allow_existing=false, permission=0o600)
  defer output.close()
  let mut remaining = (total - 40L).reinterpret_as_uint64()
  let mut written = 0UL
  let mut first = true
  while remaining > 0UL {
    let capacity = if first { 1048536 } else { 1048576 }
    let length = if remaining < capacity.to_uint64() {
      remaining.to_int()
    } else {
      capacity
    }
    let data = source.read_exactly(length)
    remaining -= length.to_uint64()
    let plain = match decryptor.segment(data, remaining == 0UL) {
      Ok(v) => v
      Err(e) => raise GoogleError(e)
    }
    if plain.length().to_uint64() > item.size - written {
      raise GoogleError("cloud file exceeds declared size")
    }
    output.write(plain)
    written += plain.length().to_uint64()
    first = false
  }
  if written != item.size {
    raise GoogleError("cloud file size mismatch")
  }
}

///|
/// Receive an encrypted Google sharing, validating all files before installation.
pub async fn cloud_receive(
  access_token : String,
  link : String,
  directory : String,
  timeout_ms~ : Int32 = 60000,
) -> Array[String] {
  if access_token == "" || timeout_ms < 0 || timeout_ms > 600000 {
    raise GoogleError("invalid cloud receive parameters")
  }
  let key = match @core.cloud_key_from_link(link) {
    Ok(v) => v
    Err(e) => raise GoogleError(e)
  }
  let sharing_id = match @core.cloud_sharing_id(key) {
    Ok(v) => v
    Err(e) => raise GoogleError(e)
  }
  let receiver_id = receiver_uuid()
  let metadata = encrypt_small(
    @core.cloud_sender_metadata("OpenQuickShare"),
    key,
    sharing_id,
    b"receiverMetadataEncryption",
  )
  let register = @core.cloud_register_request(sharing_id, receiver_id, metadata)
  let initial = grpc_call(
    "nearbysharing-pa.googleapis.com",
    "location.nearby.sharing.v1.NearbySharingService",
    "RegisterReceiver",
    access_token,
    register,
    Some(sharing_id),
  )
  let mut files = match @core.cloud_parse_downloads(initial, 4, key) {
    Ok(v) => v
    Err(e) => raise GoogleError(e)
  }
  let start = @env.now()
  while files is None {
    if @env.now() - start >= timeout_ms.to_uint64() {
      raise GoogleError("cloud sharing files did not become ready")
    }
    let response = grpc_call(
      "nearbysharing-pa.googleapis.com",
      "location.nearby.sharing.v1.NearbySharingService",
      "FindSharing",
      access_token,
      @core.cloud_find_request(sharing_id, receiver_id),
      Some(sharing_id),
    )
    files = match @core.cloud_parse_downloads(response, 1, key) {
      Ok(v) => v
      Err(e) => raise GoogleError(e)
    }
    if files is None {
      @async.sleep(2000)
    }
  }
  guard files is Some(items) else {
    raise GoogleError("missing cloud attachments")
  }
  if !@fs.exists(directory) {
    @fs.mkdir(directory, recursive=true)
  }
  let stage = "\{directory}/.openquickshare-\{random_file_id()}"
  @fs.mkdir(stage, permission=0o700)
  let encrypted_path = "\{stage}/ciphertext"
  let staged : Array[String] = []
  let output : Array[String] = []
  @async.with_task_group() <| group => {
    group.add_defer(() => {
      @async.protect_from_cancel(() => {
        @fs.remove(encrypted_path) catch {
          _ => ()
        }
        for path in staged {
          @fs.remove(path) catch {
            _ => ()
          }
        }
        @fs.rmdir(stage) catch {
          _ => ()
        }
      })
    })
    for i = 0; i < items.length(); i = i + 1 {
      let target = "\{directory}/\{items[i].name}"
      if @fs.exists(target) {
        raise GoogleError("destination file already exists")
      }
      let temporary = "\{stage}/file-\{i}"
      staged.push(temporary)
      download_ciphertext(
        items[i].url,
        encrypted_path,
        expected_ciphertext_size(items[i].size),
      )
      decrypt_file(encrypted_path, temporary, key, items[i])
      @fs.remove(encrypted_path)
      output.push(target)
    }
    for i = 0; i < items.length(); i = i + 1 {
      @fs.rename(staged[i], output[i], replace=false)
    }
  }
  output
}
