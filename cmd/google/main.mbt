///|
async fn main {
  let args = @argparse.Command(
    "oqs-google",
    about="Google sign-in and certificate synchronization.",
    flags=[FlagArg("renew")],
    positionals=[
      PositionArg("command", num_args=@argparse.ValueRange::single()),
      PositionArg("windows_exe", num_args=@argparse.ValueRange::single()),
    ],
  ).parse()
  guard args.values is { "command": [command], "windows_exe": [path], .. } else {
    fail("command and Windows executable path required")
  }
  let renew = args.flags is { "renew": true, .. }
  if renew && command != "register" {
    fail("--renew is only supported with register")
  }
  let client = @gapi.configured_client(path)
  if command == "auth" {
    let tokens = @gapi.authorize(client)
    let count = @gapi.finish_authorization(client, tokens)
    println(
      "Google authorization saved; synchronized \{count} public certificates.",
    )
    return
  }
  if command == "logout" {
    let store = @gapi.SecretStore::open()
    @async.with_task_group() <| group => {
      group.add_defer(() => @async.protect_from_cancel(() => store.close()))
      for
        service in [
          "openquickshare.google.oauth", "openquickshare.google.certificates", "openquickshare.google.private_identity",
        ] {
        ignore(store.delete(service, client.id))
      }
      ignore(
        store.delete(
          "openquickshare.google.private_identity",
          client.id + ":pending",
        ),
      )
    }
    println(
      "Local Google credentials removed; server authorization was not revoked.",
    )
    return
  }
  if command != "account-info" &&
    command != "certificates" &&
    command != "register" {
    fail("expected auth, account-info, certificates, register, or logout")
  }
  let store = @gapi.SecretStore::open()
  let refresh_token = @async.with_task_group() <| group => {
    group.add_defer(() => @async.protect_from_cancel(() => store.close()))
    match store.get("openquickshare.google.oauth", client.id) {
      Some(token) => token
      None => fail("Google sign-in required; run auth first")
    }
  }
  let tokens = @gapi.refresh(client, refresh_token)
  if command == "register" {
    @gapi.register_identity(client, tokens.access_token, force=renew)
    println("PC identity registered or renewed with Google.")
  } else if command == "certificates" {
    let count = @gapi.sync_certificates(client, tokens.access_token)
    println("Synchronized \{count} public certificates to the desktop keyring.")
  } else {
    let result = @gapi.grpc_call(
      "nearby.googleapis.com",
      "google.nearby.identity.v1.NearbyService",
      "GetAccountInfo",
      tokens.access_token,
      b"",
      None,
    )
    let (id, capabilities) = match @core.parse_account_info(result) {
      Ok(v) => v
      Err(e) => fail(e)
    }
    println("Nearby account ID: \{id}")
    println("Capability count: \{capabilities.length()}")
  }
}
