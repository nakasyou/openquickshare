///|
fn start_shell(script : String) -> Int32 {
  guard command_args("/bin/sh", ["-c", script]) is Some(packed) else {
    return -1
  }
  oqs_start(packed, packed.length())
}

///|
fn collect_child(handle : Int32) -> (Int32, String) {
  let deadline = @env.now() + 5000UL
  let mut output = ""
  while @env.now() < deadline {
    let data = oqs_read(handle)
    output += @utf8.decode_lossy(data[:])
    let status = oqs_poll(handle)
    if status != 0 {
      oqs_finish(handle)
      return (status, output)
    }
  }
  oqs_stop(handle)
  (0, output)
}

///|
test "independent children receive input and deliver their own output" {
  let listener = start_shell("read value; printf 'listener: %s\\n' \"$value\"")
  let picker = start_shell("printf '/tmp/chosen file\\n'")
  assert_true(listener >= 0 && picker >= 0 && listener != picker)
  let (picked, path) = collect_child(picker)
  assert_eq(picked, 1)
  assert_eq(path.trim().to_owned(), "/tmp/chosen file")
  assert_eq(oqs_poll(listener), 0)
  assert_eq(oqs_input(listener, b"approved\n", 9), 0)
  let (received, reply) = collect_child(listener)
  assert_eq(received, 1)
  assert_eq(reply.trim().to_owned(), "listener: approved")
}

///|
test "stopping discovery leaves an independent listener running" {
  let discovery = start_shell("read value")
  let listener = start_shell("read value")
  assert_true(discovery >= 0 && listener >= 0 && discovery != listener)
  oqs_stop(discovery)
  let (stopped, _) = collect_child(discovery)
  assert_true(stopped > 1)
  assert_eq(oqs_poll(listener), 0)
  assert_eq(oqs_input(listener, b"done\n", 5), 0)
  let (received, _) = collect_child(listener)
  assert_eq(received, 1)
}

///|
test "process slots reject overflow and can be reused after reaping" {
  let handles = []
  for _ in 0..<8 {
    handles.push(start_shell("read value"))
  }
  let overflow = start_shell("exit 0")
  let mut reclaimed = true
  for handle in handles {
    if handle < 0 {
      reclaimed = false
    } else {
      oqs_stop(handle)
      let (status, _) = collect_child(handle)
      reclaimed = reclaimed && status > 1
    }
  }
  assert_eq(overflow, -1)
  assert_true(reclaimed)
  let reused = start_shell("exit 0")
  assert_true(reused >= 0)
  let (status, _) = collect_child(reused)
  assert_eq(status, 1)
}

///|
test "nearby send waits for discovery cleanup and retains the original files" {
  let scan = start_shell("read value")
  assert_true(scan >= 0)
  let original = {
    ..initial(),
    cli: "/bin/true",
    files: ["/tmp/original"],
    peer: "PEER",
    jobs: [new_job("find", scan, [])],
  }
  let queued = run(original, "send-auto")
  assert_true(queued.queued is Some(send) && send.files == ["/tmp/original"])
  assert_true(queued.jobs[0].stopping)
  assert_true(unavailable(queued, "receive-lan") is Some(_))
  let mut current = { ..queued, files: [], }
  let deadline = @env.now() + 5000UL
  while current.queued is Some(_) && @env.now() < deadline {
    current = poll(current)
  }
  assert_true(current.queued is None)
  assert_eq(current.jobs.length(), 1)
  assert_eq(current.jobs[0].operation, "send-lan")
  assert_eq(current.jobs[0].files, ["/tmp/original"])
  let (status, _) = collect_child(current.jobs[0].handle)
  assert_eq(status, 1)
}
