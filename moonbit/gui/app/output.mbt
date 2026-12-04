///|
fn basename(path : String) -> String {
  let parts = path.split("/")
  let mut name = path
  for part in parts {
    if part.length() > 0 {
      name = part.to_owned()
    }
  }
  name
}

///|
fn parse_line(model : Model, job : Job, raw : String) -> (Model, Job) {
  let line = raw.trim().to_owned()
  if line == "" {
    return (model, job)
  }
  let operation = job.operation
  if operation == "choose-file" && raw.has_prefix("/") {
    let path = if raw.has_suffix("\r") {
      raw[:raw.length() - 1].to_owned()
    } else {
      raw
    }
    return ({ ..model, files: model.files + [path], }, job)
  }
  let log = model.log.copy()
  log.push(operation_label(operation) + " · " + line)
  if log.length() > 100 {
    ignore(log.remove(0))
  }
  let model = { ..model, log, }
  if job.stopping {
    return (model, job)
  }
  let nearby = operation_group(operation) == "nearby"
  if nearby && line.has_prefix("Confirmation PIN: ") {
    return (model, { ..job, pin: line[18:].to_owned(), })
  }
  if nearby && line.has_prefix("Compare the PIN") && line.has_suffix("[y/N]") {
    return (
      model,
      {
        ..job,
        approval: true,
        progress: None,
        status: "Waiting for PIN confirmation",
      },
    )
  }
  if nearby && line.has_prefix("OQS_PROGRESS\t") {
    let fields = line.split("\t").map(field => field.to_owned()).collect()
    if fields.length() >= 6 {
      let percent = @string.parse_int(fields[1]) catch { _ => -1 }
      let index = @string.parse_int(fields[4]) catch { _ => 0 }
      if percent >= 0 && percent <= 100 {
        let filename = if !operation.has_prefix("receive-") &&
          index > 0 &&
          index <= job.files.length() {
          basename(job.files[index - 1])
        } else {
          job.filename
        }
        let phase = if percent == 100 && !operation.has_prefix("receive-") {
          "Waiting for receiver"
        } else if operation.has_prefix("receive-") {
          "Receiving"
        } else {
          "Sending"
        }
        return (
          model,
          {
            ..job,
            progress: Some(percent),
            status: "\{phase} · \{percent}% · File \{fields[4]} of \{fields[5]}",
            filename,
          },
        )
      }
    }
  }
  if operation_group(operation) == "discovery" {
    if line.has_prefix("[Find] LAN search failed:") ||
      line.has_prefix("[Find] Bluetooth search failed:") {
      let transport = if line.has_prefix("[Find] LAN") {
        "Wi-Fi"
      } else {
        "Bluetooth"
      }
      let message = transport + " discovery failed."
      return (
        model,
        {
          ..job,
          error: if job.error == "" {
            message
          } else {
            job.error + " " + message
          },
        },
      )
    }
    let fields = line.split("\t").map(field => field.to_owned()).collect()
    let peers = model.peers.copy()
    let peer = if operation == "find" &&
      fields.length() == 6 &&
      fields[0] == "OQS_DEVICE" {
      integrate_device(
        peers,
        fields[1],
        fields[2],
        fields[3],
        fields[4] == "same-account-candidate",
        fields[5],
        model.peer,
      )
    } else if operation != "find" && fields.length() >= 3 {
      let medium = if operation == "scan" { "lan" } else { "ble" }
      let group = if fields.length() >= 6 { fields[5] } else { "" }
      integrate_device(
        peers,
        medium,
        fields[0],
        fields[1],
        fields.length() >= 5 && fields[4] == "same-account-candidate",
        group,
        model.peer,
      )
    } else {
      model.peer
    }
    return (
      { ..model, peers, peer, },
      { ..job, status: "Searching · \{peers.length()} found", },
    )
  }
  if operation == "qr-send" && line.has_prefix("Nearby link: ") {
    return (
      { ..model, qr_link: line[13:].to_owned(), },
      { ..job, status: "Scan the QR code on the receiving device", },
    )
  }
  if operation == "cloud-send" && line.has_prefix("https://") {
    return (
      { ..model, cloud_link: line, },
      { ..job, status: "Share link ready", },
    )
  }
  if operation_group(operation) == "account" {
    if line.has_prefix("Nearby account ID: ") {
      return (
        {
          ..model,
          account_id: line[19:].to_owned(),
          signed_in: true,
          account_status: "Signed in",
        },
        job,
      )
    }
    if line.has_prefix("Capability count: ") {
      return ({ ..model, capabilities: line[18:].to_owned(), }, job)
    }
    if line.has_prefix("Google authorization saved") ||
      line.has_prefix("PC identity registered") ||
      line.has_prefix("Synchronized ") {
      return (
        {
          ..model,
          signed_in: true,
          device_registered: model.device_registered || operation == "register",
          certificates_synced: model.certificates_synced ||
          operation == "auth" ||
          operation == "certificates",
          account_status: line,
        },
        { ..job, status: line, },
      )
    }
  }
  if line.contains("Google sign-in required") {
    return (
      model,
      {
        ..job,
        error: "Google sign-in required. Open the Account tab to sign in.",
      },
    )
  }
  if line.has_prefix("Transfer failed:") ||
    line.contains("cloud sharing failed:") ||
    line.contains("cloud receive failed:") ||
    line.contains("Could not inspect") ||
    line.contains("executable not found") {
    return (
      model,
      { ..job, error: line, progress: None, approval: false, pin: "", },
    )
  }
  if nearby && line.contains("Writing file: ") {
    let parts = line.split("Writing file: ").collect()
    let path = parts[1].split(", size=").collect()[0].to_owned()
    return (
      model,
      {
        ..job,
        filename: basename(path),
        status: "Receiving " + basename(path),
      },
    )
  }
  if line.has_prefix("Received ") ||
    line.has_prefix("Receiver confirmed") ||
    line.has_prefix("File bytes sent, but") {
    return (
      { ..model, notice: line, },
      {
        ..job,
        status: line,
        progress: None,
        approval: false,
        pin: "",
        error: "",
      },
    )
  }
  if nearby && line.contains("Negotiating Nearby") {
    return (
      model,
      {
        ..job,
        status: "Establishing an encrypted connection",
        error: "",
        pin: "",
      },
    )
  }
  if nearby &&
    (line.has_prefix("Listening as ") || line.contains("Waiting for sender")) {
    return (model, { ..job, status: "Listening for nearby senders", })
  }
  if nearby && line.contains("awaiting receiver response") {
    return (model, { ..job, status: "Waiting for the receiver to accept", })
  }
  (model, job)
}

///|
fn mirror_cli_output(job : Job, line : String) -> Unit {
  if (
      operation_group(job.operation) == "discovery" ||
      (operation_group(job.operation) == "nearby" && job.operation != "qr-send")
    ) &&
    line.trim().length() > 0 {
    let bytes = @utf8.encode(line.trim().to_owned())
    oqs_log_stdout(bytes, bytes.length())
  }
}

///|
fn parse_output(
  model : Model,
  job : Job,
  data : Bytes,
  eof : Bool,
  mirror~ : Bool = false,
) -> (Model, Job) {
  let mut next = model
  let mut current = job
  let pending : Array[Byte] = []
  for source in [job.pending, data] {
    for byte in source {
      if byte == b'\n' {
        let bytes = Bytes::from_array(pending)
        let line = @utf8.decode_lossy(bytes[:])
        if mirror {
          mirror_cli_output(job, line)
        }
        let (updated, parsed) = parse_line(next, current, line)
        next = updated
        current = parsed
        pending.clear()
      } else if pending.length() < 65536 {
        pending.push(byte)
      }
    }
  }
  if eof && !pending.is_empty() {
    let bytes = Bytes::from_array(pending)
    let line = @utf8.decode_lossy(bytes[:])
    if mirror {
      mirror_cli_output(job, line)
    }
    return parse_line(next, { ..current, pending: b"", }, line)
  }
  (next, { ..current, pending: Bytes::from_array(pending), })
}

///|
fn finish_job(model : Model, job : Job, result : Int32) -> Model {
  let label = operation_label(job.operation)
  let notice = if job.stopping {
    label + " stopped."
  } else if job.error != "" {
    job.error
  } else if job.operation == "choose-file" && result == 2 {
    "File selection cancelled."
  } else if result != 1 {
    "\{label} failed (exit \{result - 1}). Details & logs contains the CLI output."
  } else if job.status.has_prefix("Received ") ||
    job.status.has_prefix("Receiver confirmed") ||
    job.status.has_prefix("File bytes sent, but") ||
    job.status == "Transfer rejected" {
    job.status
  } else if operation_group(job.operation) == "discovery" {
    "Discovery finished · \{model.peers.length()} found."
  } else if job.operation == "choose-file" {
    "\{model.files.length()} files selected."
  } else if job.operation == "cloud-send" && model.cloud_link != "" {
    "Share link ready in Links."
  } else {
    label + " finished."
  }
  {
    ..model,
    notice,
    qr_link: if job.operation == "qr-send" {
      ""
    } else {
      model.qr_link
    },
    account_status: if operation_group(job.operation) == "account" &&
      !job.stopping &&
      result != 1 {
      notice
    } else {
      model.account_status
    },
  }
}

///|
fn poll(model : Model) -> Model {
  let mut next = model
  let remaining = []
  for job in model.jobs {
    let data = oqs_read(job.handle)
    let result = oqs_poll(job.handle)
    let (parsed, current) = parse_output(
      next,
      job,
      data,
      result > 0,
      mirror=true,
    )
    next = parsed
    if result > 0 {
      oqs_finish(job.handle)
      mirror_cli_output(
        job,
        "[\{operation_label(job.operation)}] Process exited with code \{result - 1}",
      )
      next = finish_job(next, current, result)
    } else {
      remaining.push(current)
    }
  }
  next = { ..next, jobs: remaining, }
  if next.queued is Some(send) && active_job(next, "discovery") is None {
    return launch(
      { ..next, queued: None, },
      send.operation,
      send.packed,
      send.files,
    )
  }
  next
}
