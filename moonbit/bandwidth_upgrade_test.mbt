///|
test "wifi LAN bandwidth upgrade roundtrip" {
  let path = [
    @openquickshare.UpgradeAddress::{ ip: b"\xc0\xa8\x01\x02", port: 12345, },
    @openquickshare.UpgradeAddress::{ ip: b"\x0a\x00\x00\x03", port: 23456, },
  ]
  let frame = @openquickshare.upgrade_lan_path(path).unwrap()
  let parsed = @openquickshare.parse_upgrade_event(frame).unwrap()
  assert_true(
    parsed is PathAvailable({ addresses, introduction_ack: true, }) &&
    addresses == path,
  )
}

///|
test "upgrade events and introduction roundtrip" {
  assert_true(
    @openquickshare.parse_upgrade_event(@openquickshare.upgrade_event_frame(2)).unwrap()
    is LastWrite,
  )
  assert_true(
    @openquickshare.parse_upgrade_event(@openquickshare.upgrade_event_frame(3)).unwrap()
    is SafeToClose,
  )
  assert_true(
    @openquickshare.parse_upgrade_event(
      @openquickshare.upgrade_introduction(b"MB01"),
    ).unwrap()
    is Introduction(b"MB01", false),
  )
}

///|
test "LAN upgrade refuses unsafe endpoints" {
  assert_true(
    @openquickshare.upgrade_lan_path([
      @openquickshare.UpgradeAddress::{ ip: b"\x7f\x00\x00\x01", port: 80, },
    ])
    is Err(_),
  )
  assert_true(
    @openquickshare.upgrade_lan_path([
      @openquickshare.UpgradeAddress::{ ip: b"\xa9\xfe\x01\x01", port: 80, },
    ])
    is Err(_),
  )
  assert_true(
    @openquickshare.upgrade_lan_path([
      @openquickshare.UpgradeAddress::{ ip: b"\xc0\xa8\x01\x01", port: 0, },
    ])
    is Err(_),
  )
}

///|
test "upgrade failure retains offered path metadata" {
  let offered = @openquickshare.upgrade_lan_path([
    @openquickshare.UpgradeAddress::{ ip: b"\xc0\xa8\x01\x02", port: 12345, },
  ]).unwrap()
  let failure = @openquickshare.upgrade_failure(offered).unwrap()
  // The body retains the original UpgradePathInfo; only the event changes.
  let (_, offered_body) = @openquickshare.parse_offline_frame(offered).unwrap()
  let (_, failed_body) = @openquickshare.parse_offline_frame(failure).unwrap()
  assert_eq(offered_body.length(), failed_body.length())
  assert_eq(offered_body[0], failed_body[0])
  assert_eq(offered_body[1], b'\x01')
  assert_eq(failed_body[1], b'\x05')
  assert_eq(offered_body[2:].to_owned(), failed_body[2:].to_owned())
}
