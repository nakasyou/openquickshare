///|
test "certificate cache retains numeric IDs and expiry timestamps" {
  let records : Array[CertificateCacheEntry] = [
    { id: 9223372036854775807L, data: "YWJj", expires: 1700000000L, },
  ]
  let text = certificate_cache_json(records)
  assert_eq(
    text, "[{\"id\":9223372036854775807,\"data\":\"YWJj\",\"expires\":1700000000}]",
  )
  assert_true(@json.parse(text) is _)
}

///|
test "Python-style numeric cache entries are accepted and expired entries are skipped" {
  let json = @json.parse("[{\"id\":123,\"data\":\"AA==\",\"expires\":1}]")
  let result = parse_certificate_entries(json, 2UL).unwrap()
  assert_eq(result.length(), 0)
  let bad = @json.parse("[{\"data\":\"AA==\",\"expires\":\"1\"}]")
  assert_true(parse_certificate_entries(bad, 2UL) is Err(_))
}

///|
test "unexpired shared credentials missing certificate fields are ignored" {
  let json = @json.parse("[{\"data\":\"CgEB\",\"expires\":10}]")
  let result = parse_certificate_entries(json, 2UL).unwrap()
  assert_eq(result.length(), 0)
}
