///|
/// Reports bytes written to the transport; receiver confirmation is separate.
pub struct SendProgress {
  total : UInt64
  count : Int32
  mut completed : UInt64
  mut index : Int32
  mut last_time : UInt64
  mut finished_count : Int32
}

///|
pub fn SendProgress::new(sizes : Array[UInt64]) -> SendProgress raise {
  let mut total = 0UL
  for size in sizes {
    if size > 18446744073709551615UL - total {
      raise TransportError("total file size overflow")
    }
    total += size
  }
  {
    total,
    count: sizes.length(),
    completed: 0UL,
    index: 0,
    last_time: 0UL,
    finished_count: 0,
  }
}

///|
pub fn SendProgress::start_file(self : SendProgress) -> Unit {
  self.index += 1
  self.emit(self.completed)
}

///|
pub fn SendProgress::update(self : SendProgress, offset : UInt64) -> Unit {
  let now = @env.now()
  if now >= self.last_time + 250UL {
    self.emit(self.completed + offset)
  }
}

///|
pub fn SendProgress::finish_file(self : SendProgress, size : UInt64) -> Unit {
  self.completed += size
  self.finished_count += 1
  self.emit(self.completed)
}

///|
fn SendProgress::emit(self : SendProgress, sent : UInt64) -> Unit {
  self.last_time = @env.now()
  let percent = if self.total == 0UL {
    if self.finished_count >= self.count {
      100
    } else {
      0
    }
  } else {
    (sent.to_double() * 100.0 / self.total.to_double()).to_int()
  }
  emit_progress(percent, sent, self.total, self.index, self.count)
}

///|
/// Reports bytes received from the transport by scanning incoming file states.
pub struct ReceiveProgress {
  total : UInt64
  count : Int32
  mut last_time : UInt64
}

///|
pub fn ReceiveProgress::new(sizes : Array[UInt64]) -> ReceiveProgress raise {
  let mut total = 0UL
  for size in sizes {
    if size > 18446744073709551615UL - total {
      raise TransportError("total file size overflow")
    }
    total += size
  }
  { total, count: sizes.length(), last_time: 0UL, }
}

///|
/// Aggregate incoming file states; emits a line once files start arriving and
/// always once every file is complete.
pub fn ReceiveProgress::update(
  self : ReceiveProgress,
  files : Array[IncomingFile],
) -> Unit {
  let mut received = 0UL
  let mut index = 0
  let mut finished = 0
  for file in files {
    received += file.offset
    if file.complete || file.offset > 0UL {
      index += 1
    }
    if file.complete {
      finished += 1
    }
  }
  let now = @env.now()
  if finished < self.count &&
    self.last_time != 0UL &&
    now < self.last_time + 250UL {
    return
  }
  self.last_time = now
  let percent = if self.total == 0UL {
    if finished >= self.count {
      100
    } else {
      0
    }
  } else {
    (received.to_double() * 100.0 / self.total.to_double()).to_int()
  }
  emit_progress(percent, received, self.total, index, self.count)
}

///|
fn emit_progress(
  percent : Int32,
  done : UInt64,
  total : UInt64,
  index : Int32,
  count : Int32,
) -> Unit {
  println(
    "OQS_PROGRESS\t\{percent}\t\{done}\t\{total}\t\{index}\t\{count}\t\{format_size(done)}\t\{format_size(total)}",
  )
}

///|
fn format_size(bytes : UInt64) -> String {
  if bytes < 1024UL {
    return "\{bytes} B"
  }
  let unit = if bytes < 1048576UL { 1024UL } else { 1048576UL }
  let suffix = if unit == 1024UL { "KiB" } else { "MiB" }
  let whole = bytes / unit
  let fractional = bytes % unit * 10UL / unit
  "\{whole}.\{fractional} \{suffix}"
}
