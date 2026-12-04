///|
async fn main {
  let args = @argparse.Command(
    "oqs-identity-check",
    about="Check whether this Windows client has a locally registered identity.",
    flags=[FlagArg("prepare-receive")],
    positionals=[
      PositionArg("windows_exe", num_args=@argparse.ValueRange::single()),
    ],
  ).parse()
  guard args.values is { "windows_exe": [path], .. } else {
    fail("Windows executable path required")
  }
  let client = @google.configured_client(path)
  if args.flags is { "prepare-receive": true, .. } {
    let ready = prepare_receive(client) catch {
      @google.GoogleError(message) => {
        @stdio.stderr.write("Google self-share unavailable: \{message}\n")
        false
      }
      err => {
        @stdio.stderr.write("Google self-share unavailable: \{err}\n")
        false
      }
    }
    println(if ready { "registered" } else { "unregistered" })
  } else if @google.has_registered_identity(client) {
    println("registered")
  } else {
    println("unregistered")
  }
}

///|
async fn prepare_receive(client : @core.WindowsClient) -> Bool {
  if !@google.has_registered_identity(client) {
    return false
  }
  @google.refresh_identity_if_needed(client)
  let trust = @google.load_trust(client)
  if trust.identity_count() == 0 {
    @stdio.stderr.write(
      "Google self-share unavailable: no active local identity\n",
    )
    return false
  }
  true
}
