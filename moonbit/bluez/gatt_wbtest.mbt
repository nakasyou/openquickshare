///|
fn device_object(path : String, connected : Bool, resolved : Bool) -> Value {
  StructValue([
    StringValue(path),
    ArrayValue([
      StructValue([
        StringValue("org.bluez.Device1"),
        ArrayValue([
          StructValue([
            StringValue("Connected"),
            VariantValue("b", BoolValue(connected)),
          ]),
          StructValue([
            StringValue("ServicesResolved"),
            VariantValue("b", BoolValue(resolved)),
          ]),
        ]),
      ]),
    ]),
  ])
}

///|
test "GATT characteristics require a connected and resolved device" {
  let path = "/org/bluez/hci0/dev_1"
  assert_false(gatt_device_ready([], path))
  assert_false(gatt_device_ready([device_object(path, false, true)], path))
  assert_false(gatt_device_ready([device_object(path, true, false)], path))
  assert_false(gatt_device_ready([device_object("other", true, true)], path))
  assert_true(gatt_device_ready([device_object(path, true, true)], path))
}
