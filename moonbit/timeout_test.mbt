///|
test "parse timeout seconds safely" {
  assert_eq(@openquickshare.parse_timeout_seconds("1.25"), Ok(1250))
  assert_eq(@openquickshare.parse_timeout_seconds("600"), Ok(600000))
  assert_true(@openquickshare.parse_timeout_seconds("0") is Err(_))
  assert_true(@openquickshare.parse_timeout_seconds("601") is Err(_))
  assert_true(@openquickshare.parse_timeout_seconds("NaN") is Err(_))
  assert_true(@openquickshare.parse_timeout_seconds("invalid") is Err(_))
}
