///|
async fn main {
  run() catch {
    @gapi.GoogleError(message) => fail("cloud receive failed: \{message}")
    err => raise err
  }
}

///|
async fn run() -> Unit {
  let args = @argparse.Command(
    "oqs-cloud-receive",
    about="Receive an encrypted Quick Share link from standard input.",
    options=[OptionArg("timeout")],
    positionals=[
      PositionArg("windows_exe", num_args=@argparse.ValueRange::single()),
      PositionArg("directory", num_args=@argparse.ValueRange::single()),
    ],
  ).parse()
  guard args.values is { "windows_exe": [path], "directory": [directory], .. } else {
    fail("Windows executable and destination required")
  }
  let timeout = match args.values {
    { "timeout": [value], .. } =>
      match @core.parse_timeout_seconds(value) {
        Ok(ms) => ms
        Err(e) => fail(e)
      }
    _ => 60000
  }
  let client = @gapi.configured_client(path)
  let store = @gapi.SecretStore::open()
  let refresh_token = @async.with_task_group() <| group => {
    group.add_defer(() => @async.protect_from_cancel(() => store.close()))
    match store.get("openquickshare.google.oauth", client.id) {
      Some(v) => v
      None => fail("Google sign-in required")
    }
  }
  let token = @gapi.refresh(client, refresh_token)
  println("Paste the Quick Share link and press Enter:")
  guard @stdio.stdin.read_until("\n") is Some(link) else {
    fail("sharing link required")
  }
  let paths = @gapi.cloud_receive(
    token.access_token,
    link.trim().to_owned(),
    directory,
    timeout_ms=timeout,
  )
  println("Received \{paths.length()} file(s).")
  for item in paths {
    println(item)
  }
}
