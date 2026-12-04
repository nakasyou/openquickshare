///|
priv struct CertificateCacheEntry {
  id : Int64
  data : String
  expires : Int64
}

///|
/// Download and replace the Python-compatible cached certificate collection.
pub async fn sync_certificates(
  client : @core.WindowsClient,
  access_token : String,
) -> Int32 {
  let records : Array[CertificateCacheEntry] = []
  let mut page = ""
  let mut count = 0
  for ;; {
    if count >= 100 {
      raise GoogleError("too many certificate pages")
    }
    count += 1
    let response = grpc_call(
      "nearby.googleapis.com",
      "google.nearby.identity.v1.NearbyService",
      "QuerySharedCredentials",
      access_token,
      @core.query_credentials_request(page),
      None,
    )
    let (certs, next) = match @core.parse_credentials_page(response) {
      Ok(v) => v
      Err(e) => raise GoogleError(e)
    }
    for cert in certs {
      records.push({
        id: cert.id.reinterpret_as_int64(),
        data: @base64.encode(cert.data[:], kind=Std, padding=true),
        expires: cert.expires.reinterpret_as_int64(),
      })
    }
    if next == "" {
      break
    }
    if next == page {
      raise GoogleError("repeated certificate page token")
    }
    page = next
  }
  let serialized = certificate_cache_json(records)
  let store = SecretStore::open()
  @async.with_task_group() <| group => {
    group.add_defer(() => @async.protect_from_cancel(() => store.close()))
    store.put("openquickshare.google.certificates", client.id, serialized)
  }
  records.length()
}

///|
fn certificate_cache_json(records : Array[CertificateCacheEntry]) -> String {
  let serialized = StringBuilder()
  serialized.write_char('[')
  for i = 0; i < records.length(); i = i + 1 {
    if i > 0 {
      serialized.write_char(',')
    }
    let record = records[i]
    serialized.write_string(
      "{\"id\":\{record.id},\"data\":\"\{record.data}\",\"expires\":\{record.expires}}",
    )
  }
  serialized.write_char(']')
  serialized.to_string()
}
