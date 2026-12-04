///|
test "integrated discovery combines routes and prefers LAN" {
  let peers : Array[Peer] = []
  ignore(
    integrate_device(peers, "ble", "AA:BB", "Pixel", true, "cert:1:31", ""),
  )
  let selected = integrate_device(
    peers,
    "lan",
    "1ABC",
    "Pixel",
    true,
    "cert:1:31",
    peers[0].id,
  )
  inspect(peers.length(), content="1")
  inspect(peers[0].lan_id, content="1ABC")
  inspect(peers[0].ble_id, content="AA:BB")
  let model = { ..initial(), peers, peer: selected, files: ["/tmp/file"], }
  inspect(selected_send_operation(model), content="send-lan")
  match command(model, "send-lan") {
    Ok(args) => {
      inspect(args[0], content="send-lan")
      inspect(args[1], content="1ABC")
    }
    Err(_) => fail("Expected a LAN send command")
  }
}

///|
test "discovery promotes selected device and separates unrelated devices" {
  let peers : Array[Peer] = []
  ignore(integrate_device(peers, "ble", "AA:BB", "", false, "-", ""))
  let selected = integrate_device(
    peers,
    "ble",
    "AA:BB",
    "Pixel",
    true,
    "cert:1:31",
    peers[0].id,
  )
  ignore(
    integrate_device(peers, "lan", "1ABC", "Pixel", true, "cert:1:31", selected),
  )
  ignore(
    integrate_device(
      peers, "ble", "CC:DD", "Other", true, "cert:2:31", selected,
    ),
  )
  inspect(peers.length(), content="2")
  inspect(selected, content="device:cert:1:31")
  inspect(peers[0].lan_id, content="1ABC")
}

///|
test "matching advertisements merge without asserting ownership" {
  let peers : Array[Peer] = []
  ignore(integrate_device(peers, "lan", "1ABC", "", false, "ad:1:2", ""))
  ignore(integrate_device(peers, "ble", "AA:BB", "", false, "ad:1:2", ""))
  inspect(peers.length(), content="1")
  inspect(peers[0].own_candidate, content="false")
}

///|
test "logs are initially hidden and toggle independently of active jobs" {
  let model = { ..initial(), jobs: [new_job("receive-lan", 0, [])], }
  assert_false(model.logs_open)
  let (expanded, _) = update(model, ToggleLogs)
  assert_true(expanded.logs_open)
  let (collapsed, _) = update(expanded, ToggleLogs)
  assert_false(collapsed.logs_open)
  assert_eq(collapsed.jobs.length(), 1)
}

///|
test "discovery and receive leave picker, links and account actions available" {
  let base = { ..initial(), picker: "/picker", cli: "/cli", files: ["/file"], }
  let discovery = { ..base, jobs: [new_job("find", 0, [])], }
  assert_true(unavailable(discovery, "choose-file") is None)
  assert_true(unavailable(discovery, "receive-lan") is None)
  assert_true(unavailable(discovery, "send-lan") is Some(_))
  assert_true(unavailable({ ..discovery, peer: "PEER", }, "send-lan") is None)
  let concurrent = {
    ..discovery,
    jobs: discovery.jobs +
    [new_job("receive-lan", 1, []), new_job("choose-file", 2, [])],
  }
  assert_true(unavailable(concurrent, "choose-file") is Some(_))
  assert_true(unavailable(concurrent, "receive-ble") is Some(_))
  assert_true(
    unavailable({ ..concurrent, peer: "PEER", }, "send-lan") is Some(_),
  )
  assert_true(unavailable(concurrent, "cloud-send") is None)
  assert_true(unavailable(concurrent, "account-info") is None)
  let (switched, _) = update(concurrent, SelectTab(Account))
  let (added, _) = update(switched, FilesDropped(["/second"]))
  let (removed, _) = update(added, RemoveFile(0))
  assert_eq(removed.jobs.length(), 3)
  assert_eq(removed.files, ["/second"])
}

///|
test "PIN stays contextual and split progress is associated with the correct job" {
  let model = initial()
  let job = new_job("send-lan", 0, ["/tmp/holiday.jpg"])
  let (model, job) = parse_output(
    model, job, b"Confirmation PIN: 0042\r\nCompare the PIN on the", false,
  )
  assert_eq(job.pin, "0042")
  assert_false(job.approval)
  assert_true(job.progress is None)
  let (model, job) = parse_output(
    model, job, b" receiving device. Continue? [y/N]\r\n", false,
  )
  assert_true(job.approval)
  let (model, job) = parse_line(
    model,
    { ..job, approval: false, },
    "OQS_PROGRESS\t41\t41\t100\t1\t1",
  )
  assert_false(job.approval)
  assert_true(job.progress is Some(41))
  assert_eq(job.filename, "holiday.jpg")
  let (model, job) = parse_line(model, job, "Receiver confirmed all files.")
  assert_true(job.progress is None)
  assert_eq(model.notice, "Receiver confirmed all files.")
}

///|
test "account fields and file picker preserve data across independent output" {
  let model = initial()
  let account = new_job("account-info", 0, [])
  let picker = new_job("choose-file", 1, [])
  let (model, account) = parse_line(
    model, account, "Nearby account ID: example-id",
  )
  let (model, _) = parse_output(
    model,
    picker,
    @utf8.encode("/tmp/日本語  "),
    true,
  )
  let (model, _) = parse_line(model, account, "Capability count: 4")
  assert_eq(model.files, ["/tmp/日本語  "])
  assert_eq(model.account_id, "example-id")
  assert_eq(model.capabilities, "4")
}

///|
test "account status tracks sign-in, registration, and certificate sync independently" {
  let initial = initial()
  let (signed_in, _) = parse_line(
    initial,
    new_job("auth", 0, []),
    "Google authorization saved; synchronized 2 public certificates.",
  )
  assert_true(signed_in.signed_in)
  assert_true(signed_in.certificates_synced)
  assert_false(signed_in.device_registered)
  let (registered, _) = parse_line(
    signed_in,
    new_job("register", 1, []),
    "PC identity registered or renewed with Google.",
  )
  assert_true(registered.signed_in)
  assert_true(registered.device_registered)
  assert_true(registered.certificates_synced)
}

///|
test "window resize updates the model and switches layout at both breakpoints" {
  let model = initial()
  assert_eq(model.window_width, initial_width)
  assert_eq(model.window_height, initial_height)
  assert_true(responsive_layout(model.window_width).mode == Standard)
  let (narrow, _) = update(model, Resized(660.0, 520.0))
  assert_eq(narrow.window_height, 520.0)
  let layout = responsive_layout(narrow.window_width)
  assert_true(layout.mode == Compact)
  assert_eq(layout.main, layout.width)
  assert_eq(layout.activity, layout.width)
  assert_true(responsive_layout(819.0).mode == Compact)
  let standard = responsive_layout(820.0)
  assert_true(standard.mode == Standard)
  assert_true(standard.main > standard.activity)
  assert_eq(standard.main + column_gap + standard.activity, standard.width)
  assert_true(responsive_layout(1239.0).mode == Standard)
  assert_true(responsive_layout(1240.0).mode == Wide)
  let (wide, _) = update(narrow, Resized(1400.0, 880.0))
  let layout = responsive_layout(wide.window_width)
  assert_eq(wide.window_height, 880.0)
  assert_true(layout.mode == Wide)
  assert_eq(layout.width, 1280.0)
  assert_true(layout.main > standard.main)
  assert_true(layout.activity > standard.activity)
}
