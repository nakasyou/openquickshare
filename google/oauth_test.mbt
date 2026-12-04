///|
test "OAuth token response validation" {
  let tokens = @google.parse_token_response(
    "{\"access_token\":\"a\",\"refresh_token\":\"r\"}",
  ).unwrap()
  assert_eq(tokens.access_token, "a")
  assert_eq(tokens.refresh_token, Some("r"))
  assert_true(
    @google.parse_token_response("{\"refresh_token\":\"r\"}") is Err(_),
  )
  assert_true(@google.parse_token_response("not json") is Err(_))
}
