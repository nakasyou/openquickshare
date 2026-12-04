///|
async fn main {
  run() catch {
    @gapi.GoogleError(message) => fail("cloud sharing failed: \{message}")
    err => raise err
  }
}

///|
async fn run() -> Unit {
  let args = @argparse.Command(
    "oqs-cloud-send",
    about="Encrypt and share files through Google Quick Share.",
    positionals=[
      PositionArg("windows_exe", num_args=@argparse.ValueRange::single()),
      PositionArg("file", num_args=@argparse.ValueRange(lower=1)),
    ],
  ).parse()
  guard args.values is { "windows_exe": [path], "file": files, .. } else {
    fail("Windows executable and files required")
  }
  let client = @gapi.configured_client(path)
  let store = @gapi.SecretStore::open()
  let refresh_token = @async.with_task_group() <| group => {
    group.add_defer(() => @async.protect_from_cancel(() => store.close()))
    match store.get("openquickshare.google.oauth", client.id) {
      Some(value) => value
      None => fail("Google sign-in required")
    }
  }
  let token = @gapi.refresh(client, refresh_token)
  let link = @gapi.cloud_send(token.access_token, files)
  @stdio.stdout.write("\{link}\n")
}
