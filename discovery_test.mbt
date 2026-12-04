///|
test "LAN service identity uses URL-safe base64" {
  let ad = @openquickshare.lan_advertisement(
    b"ABCD", b"OpenQuickShare", b"0123456789abcdef",
  ).unwrap()
  assert_eq(ad.label, "I0FCQ0T8n14AAA")
  assert_eq(@openquickshare.lan_endpoint_id(ad.label[:]).unwrap(), b"ABCD")
  let info = @openquickshare.lan_endpoint_info(ad.endpoint_info[:]).unwrap()
  assert_eq(info.length(), 32)
  assert_true(@openquickshare.lan_endpoint_id("invalid") is Err(_))
}
