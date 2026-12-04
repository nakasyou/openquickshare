///|
async fn main {
  run() catch {
    @google.GoogleError(message) => fail("trust load failed: \{message}")
    err => raise err
  }
}

///|
async fn run() -> Unit {
  let client = @google.windows_client(
    "../workspaces/windows/extracted/NearbyShareExe",
  )
  let trust = @google.load_trust(client)
  println(
    "Active local identities: \{trust.identity_count()}, active cached certificates: \{trust.certificate_count()}.",
  )
  let store = @google.SecretStore::open()
  let token = store.get("openquickshare.google.oauth", client.id)
  store.close()
  if token is Some(refresh_token) {
    println("Existing refresh token found in the desktop keyring.")
    let result = @google.refresh(client, refresh_token)
    if result.access_token != "" {
      println("Google OAuth token refresh succeeded.")
    }
    let account = @google.grpc_call(
      "nearby.googleapis.com",
      "google.nearby.identity.v1.NearbyService",
      "GetAccountInfo",
      result.access_token,
      b"",
      None,
    )
    if account.length() > 0 {
      println("Google Nearby account info RPC succeeded.")
    }
    let response = @google.grpc_call(
      "nearby.googleapis.com",
      "google.nearby.identity.v1.NearbyService",
      "QuerySharedCredentials",
      result.access_token,
      @core.query_credentials_request(""),
      None,
    )
    let (certs, _) = @core.parse_credentials_page(response).unwrap()
    println(
      "Google returned \{certs.length()} certificate records in the first page.",
    )
  } else {
    println("No existing Google refresh token found.")
  }
}
