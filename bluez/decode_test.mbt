///|
test "decode BlueZ ObjectManager advertisement" {
  let encoder = @dbus.Encoder::new()
  encoder.array_with(8, fn(objects) {
    objects.struct_with(fn(object) {
      object.string("/org/bluez/hci0/dev_AA_BB_CC_DD_EE_FF")
      object.array_with(8, fn(interfaces) {
        interfaces.struct_with(fn(interface) {
          interface.string("org.bluez.Device1")
          interface.array_with(8, fn(properties) {
            properties.struct_with(fn(entry) {
              entry.string("Address")
              entry.variant_string("AA:BB:CC:DD:EE:FF")
            })
            properties.struct_with(fn(entry) {
              entry.string("ServiceData")
              entry.variant_with("a{sv}", fn(service_data) {
                service_data.array_with(8, fn(services) {
                  services.struct_with(fn(service) {
                    service.string("0000fef3-0000-1000-8000-00805f9b34fb")
                    service.variant_with("ay", fn(value) {
                      value.array_with(1, fn(data) {
                        for b in b"\x4a\x17\x23ABCD\x03xyz" {
                          data.byte(b)
                        }
                      })
                    })
                  })
                })
              })
            })
          })
        })
      })
    })
  })
  let peers = @bluez.parse_managed_peers(encoder.finish()).unwrap()
  assert_eq(peers.length(), 1)
  assert_eq(peers[0].address, "AA:BB:CC:DD:EE:FF")
  assert_eq(peers[0].endpoint_info, b"xyz")
  assert_true(@bluez.decode_values(b"\x05\x00\x00\x00", "s") is Err(_))
  assert_true(@bluez.decode_values(b"\x01", "z") is Err(_))
}
