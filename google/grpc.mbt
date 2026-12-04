///|
/// Invoke a unary Google Nearby gRPC endpoint over HTTPS using system curl.
/// curl receives bearer credentials through a private stdin pipe, never argv.
pub async fn grpc_call(
  host : String,
  service : String,
  rpc_method : String,
  token : String,
  payload : Bytes,
  sharing_id : String?,
) -> Bytes {
  if (
      host != "nearby.googleapis.com" ||
      service != "google.nearby.identity.v1.NearbyService"
    ) &&
    (
      host != "nearbysharing-pa.googleapis.com" ||
      service != "location.nearby.sharing.v1.NearbySharingService"
    ) {
    raise GoogleError("unsupported Google RPC endpoint")
  }
  if rpc_method == "" || token == "" {
    raise GoogleError("missing RPC method or access token")
  }
  for b in @utf8.encode(rpc_method) {
    let n = b.to_int()
    if !((n >= 65 && n <= 90) || (n >= 97 && n <= 122) || (n >= 48 && n <= 57)) {
      raise GoogleError("invalid RPC method")
    }
  }
  for b in @utf8.encode(token) {
    let n = b.to_int()
    if n <= 32 || n >= 127 || b == b'"' || b == b'\\' {
      raise GoogleError("invalid bearer token")
    }
  }
  let extra = match sharing_id {
    Some(id) => {
      for b in @utf8.encode(id) {
        let n = b.to_int()
        if n <= 32 || n >= 127 || b == b'"' || b == b'\\' {
          raise GoogleError("invalid sharing ID")
        }
      }
      "header = \"cloud-sharing-id: \{id}\"\n"
    }
    None => ""
  }
  let request = match @core.grpc_frame(payload) {
    Ok(v) => v
    Err(e) => raise GoogleError(e)
  }
  let dir = @fs.tmpdir(prefix="oqs-grpc-")
  let request_path = "\{dir}/request"
  let response_path = "\{dir}/response"
  @async.with_task_group() <| group => {
    group.add_defer(() => {
      @async.protect_from_cancel(() => {
        @fs.remove(request_path) catch {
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
    @fs.write_file(
      request_path,
      request,
      create_mode=CreateNew,
      permission=0o600,
    )
    let (input, writer) = @process.write_to_process()
    let task = group.spawn(() => {
      @process.collect_output(
        "curl",
        [
          "--silent",
          "--show-error",
          "--http2",
          "--connect-timeout",
          "10",
          "--max-time",
          "30",
          "--config",
          "-",
          "--data-binary",
          "@\{request_path}",
          "--dump-header",
          "-",
          "--output",
          response_path,
          "--write-out",
          "\\nOQS_HTTP_STATUS:%{http_code}\\n",
          "https://\{host}/\{service}/\{rpc_method}",
        ],
        stdin=input,
      )
    })
    writer.write(
      "header = \"Authorization: Bearer \{token}\"\nheader = \"Content-Type: application/grpc\"\nheader = \"TE: trailers\"\n\{extra}",
    )
    writer.close()
    let (status, output, _) = task.wait()
    if status != 0 {
      raise GoogleError("gRPC transport failed (curl exit \{status})")
    }
    let headers = output.text().to_lower()
    if !headers.contains("oqs_http_status:200") {
      raise GoogleError("gRPC endpoint returned an HTTP error")
    }
    let mut grpc_status : String? = None
    for line in headers.split("\n") {
      if line is [.. "grpc-status:", .. value] {
        grpc_status = Some(value.trim().to_owned())
      }
    }
    if grpc_status != Some("0") {
      raise GoogleError(
        "gRPC \{rpc_method} failed with status \{grpc_status.unwrap_or("missing")}",
      )
    }
    let body = @fs.read_file(response_path).binary()
    match @core.grpc_unframe(body) {
      Ok(v) => v
      Err(e) => raise GoogleError(e)
    }
  }
}
