///|
test "Windows client extraction and OAuth callback state" {
  let exe = b"x\x00123-abc.apps.googleusercontent.com\x00GOCSPX-sample_123\x00z"
  let client = @openquickshare.windows_oauth_client(exe).unwrap()
  assert_eq(client.id, "123-abc.apps.googleusercontent.com")
  assert_eq(client.secret, "GOCSPX-sample_123")
  assert_true(@openquickshare.windows_oauth_client(exe + exe) is Err(_))
  let attempt = @openquickshare.OAuthAttempt::create(
    client.id,
    "http://127.0.0.1:1234/callback",
    ["scope one"],
  ).unwrap()
  let url = attempt.authorization_url()
  let mut state = ""
  for item in url.split("&") {
    if item is [.. "state=", .. value] {
      state = value.to_owned()
    }
  }
  assert_true(state != "")
  assert_eq(
    attempt
    .validate_callback("/callback?state=\{state}&code=hello%2Fworld")
    .unwrap(),
    "hello/world",
  )
  assert_true(
    attempt.validate_callback("/callback?state=wrong&code=x") is Err(_),
  )
  assert_true(
    attempt.validate_callback("/callback?state=\{state}&code=x&code=y")
    is Err(_),
  )
  assert_true(
    attempt.validate_callback("/callback?state=\{state}&error=access_denied")
    is Err(_),
  )
}
