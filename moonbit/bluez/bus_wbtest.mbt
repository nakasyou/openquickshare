///|
test "D-Bus method error preserves the remote name and message" {
  let encoder = @dbus.Encoder::new()
  for byte in b"l\x03\x00\x01" {
    encoder.byte(byte)
  }
  let body = @dbus.Encoder::new()
  body.string("le-connection-abort-by-local")
  let body = body.finish()
  encoder.u32(body.length())
  encoder.u32(1)
  encoder.array_with(8, fields => {
    fields.struct_with(field => {
      field.byte(5)
      field.variant_with("u", value => value.u32(2))
    })
    fields.struct_with(field => {
      field.byte(4)
      field.variant_string("org.bluez.Error.Failed")
    })
    fields.struct_with(field => {
      field.byte(8)
      field.variant_with("g", value => value.signature("s"))
    })
  })
  encoder.align(8)
  let raw = encoder.finish() + body
  guard @dbus.parse_message(raw) is Some(message) else {
    fail("cannot parse test D-Bus reply")
  }
  let BusError(detail) = method_error(
    raw, message, "org.bluez.Device1", "Connect",
  )
  assert_eq(
    detail, "D-Bus method failed: org.bluez.Device1.Connect: org.bluez.Error.Failed: le-connection-abort-by-local",
  )
}
