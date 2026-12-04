///|
test "fresh P-256 keys agree" {
  let a = @openquickshare.p256_generate().unwrap()
  let b = @openquickshare.p256_generate().unwrap()
  let ap = @openquickshare.p256_public(a).unwrap()
  let bp = @openquickshare.p256_public(b).unwrap()
  assert_not_eq(a, b)
  assert_eq(
    @openquickshare.p256_shared(a, bp),
    @openquickshare.p256_shared(b, ap),
  )
}
