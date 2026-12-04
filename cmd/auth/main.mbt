///|
async fn main {
  let args = @argparse.Command(
    "oqs-auth",
    about="Authorize Google Quick Share using the Windows client.",
    positionals=[
      PositionArg("windows_exe", num_args=@argparse.ValueRange::single()),
    ],
  ).parse()
  guard args.values is { "windows_exe": [path], .. } else {
    fail("Windows executable path required")
  }
  let client = @google.configured_client(path)
  let tokens = @google.authorize(client)
  let count = @google.finish_authorization(client, tokens)
  println(
    "Google authorization saved; synchronized \{count} public certificates.",
  )
}
