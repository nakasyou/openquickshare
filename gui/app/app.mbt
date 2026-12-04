///|
#derive(Eq)
pub(all) enum Tab {
  Send
  Receive
  Cloud
  Account
}

///|
pub(all) enum Msg {
  SelectTab(Tab)
  ToggleTheme
  ChooseFile
  FilesDropped(Array[String])
  RemoveFile(Int32)
  ClearFiles
  FilePathChanged(String)
  AddFilePath
  PeerChanged(String)
  DestinationChanged(String)
  LinkChanged(String)
  SelectPeer(String)
  PrevPeers
  NextPeers
  Run(String)
  ToggleLogs
  CopyLink
  LinkCopied(Bool)
  Scroll(@core.Point)
  Resized(Double, Double)
  Tick
  Answer(Int32, Bool)
  Stop(Int32)
  CancelQueued
}

///|
pub struct Peer {
  id : String
  name : String
  own_candidate : Bool
  scan_group : String
  lan_id : String
  ble_id : String
}

///|
pub struct Model {
  tab : Tab
  dark : Bool
  picker : String
  files : Array[String]
  file_path : String
  peer : String
  destination : String
  link : String
  cli : String
  jobs : Array[Job]
  log : Array[String]
  logs_open : Bool
  notice : String
  scroll : @core.Point
  window_width : Double
  window_height : Double
  peers : Array[Peer]
  peer_page : Int32
  queued : QueuedSend?
  cloud_link : String
  signed_in : Bool
  device_registered : Bool
  certificates_synced : Bool
  account_status : String
  account_id : String
  capabilities : String
  qr_link : String
}

///|
pub struct Job {
  operation : String
  handle : Int32
  files : Array[String]
  pending : Bytes
  status : String
  pin : String
  approval : Bool
  progress : Int32?
  filename : String
  error : String
  stopping : Bool
}

///|
pub struct QueuedSend {
  operation : String
  packed : Bytes
  files : Array[String]
}

///|
pub let initial_width : Double = 1000.0

///|
pub let initial_height : Double = 704.0

///|
fn initial() -> Model {
  {
    tab: Send,
    dark: true,
    picker: @env.get_env_var("OQS_GUI_PICKER").unwrap_or(""),
    files: [],
    file_path: "",
    peer: "",
    destination: @env.get_env_var("HOME").unwrap_or(".") + "/Downloads",
    link: "",
    cli: @env.get_env_var("OQS_GUI_CLI").unwrap_or(""),
    jobs: [],
    log: [],
    logs_open: false,
    notice: "Ready to share",
    scroll: @core.Point::new(x=0.0, y=0.0),
    window_width: initial_width,
    window_height: initial_height,
    peers: [],
    peer_page: 0,
    queued: None,
    cloud_link: "",
    signed_in: false,
    device_registered: false,
    certificates_synced: false,
    account_status: "",
    account_id: "",
    capabilities: "",
    qr_link: "",
  }
}

///|
fn command(model : Model, operation : String) -> Result[Array[String], String] {
  match operation {
    "choose-file" => Ok([])
    "find"
    | "scan"
    | "ble-scan"
    | "auth"
    | "register"
    | "certificates"
    | "account-info" => Ok([operation])
    "receive-lan" | "receive-ble" =>
      if model.destination.trim().length() == 0 {
        Err("Choose a destination folder.")
      } else {
        Ok([operation, model.destination])
      }
    "send-lan" | "send-ble" => {
      let mut target = model.peer
      for candidate in model.peers {
        if candidate.id == model.peer {
          target = if operation == "send-lan" {
            candidate.lan_id
          } else {
            candidate.ble_id
          }
          break
        }
      }
      if model.files.is_empty() {
        Err("Choose at least one file to send.")
      } else if target.trim().length() == 0 {
        Err("Select a nearby device or enter its address.")
      } else {
        Ok([operation, target] + model.files)
      }
    }
    "qr-send" | "cloud-send" =>
      if model.files.is_empty() {
        Err("Choose at least one file.")
      } else {
        Ok([operation] + model.files)
      }
    "cloud-receive" =>
      if model.link.trim().length() == 0 ||
        model.destination.trim().length() == 0 {
        Err("Enter a share link and destination folder.")
      } else {
        Ok([operation, model.destination])
      }
    _ => Err("Unknown action.")
  }
}

///|
fn operation_label(operation : String) -> String {
  match operation {
    "choose-file" => "File picker"
    "find" | "scan" | "ble-scan" => "Discovery"
    "receive-lan" => "LAN receive"
    "receive-ble" => "Bluetooth receive"
    "send-lan" => "LAN send"
    "send-ble" => "Bluetooth send"
    "qr-send" => "QR sharing"
    "cloud-send" => "Link sharing"
    "cloud-receive" => "Link download"
    "auth" => "Google sign-in"
    "register" => "Device registration"
    "certificates" => "Certificate sync"
    _ => "Account details"
  }
}

///|
fn operation_group(operation : String) -> String {
  match operation {
    "find" | "scan" | "ble-scan" => "discovery"
    "send-lan" | "send-ble" | "qr-send" | "receive-lan" | "receive-ble" =>
      "nearby"
    "auth" | "register" | "certificates" | "account-info" => "account"
    _ => operation
  }
}

///|
fn active_job(model : Model, group : String) -> Job? {
  model.jobs.iter().find_first(job => operation_group(job.operation) == group)
}

///|
fn unavailable(model : Model, operation : String) -> String? {
  let group = operation_group(operation)
  if group == "nearby" && model.queued is Some(_) {
    return Some("A nearby send is queued.")
  }
  if active_job(model, group) is Some(job) {
    return Some("Stop " + operation_label(job.operation) + " first.")
  }
  if group == "discovery" &&
    active_job(model, "nearby") is Some(job) &&
    !job.operation.has_prefix("receive-") {
    return Some("Discovery is paused during nearby sending.")
  }
  if operation == "choose-file" {
    return if model.picker == "" {
      Some("File picker unavailable. You can enter a path below.")
    } else {
      None
    }
  }
  match command(model, operation) {
    Err(message) => Some(message)
    Ok(_) if model.cli == "" =>
      Some("Launch the app with scripts/run to connect the CLI.")
    Ok(_) => None
  }
}

///|
fn job_status(operation : String) -> String {
  match operation {
    "choose-file" => "Choose files in the file dialog"
    "find" | "scan" | "ble-scan" => "Looking for nearby devices"
    "receive-lan" | "receive-ble" => "Starting listener"
    "send-lan" | "send-ble" => "Connecting to the receiver"
    "qr-send" => "Preparing QR code"
    "cloud-send" => "Encrypting and uploading files"
    "cloud-receive" => "Downloading and decrypting files"
    "auth" => "Complete Google sign-in in your browser"
    "register" => "Registering this computer"
    "certificates" => "Synchronizing certificates"
    _ => "Checking Google account"
  }
}

///|
fn new_job(operation : String, handle : Int32, files : Array[String]) -> Job {
  {
    operation,
    handle,
    files,
    pending: b"",
    status: job_status(operation),
    pin: "",
    approval: false,
    progress: None,
    filename: "",
    error: "",
    stopping: false,
  }
}

///|
fn launch(
  model : Model,
  operation : String,
  packed : Bytes,
  files : Array[String],
) -> Model {
  let handle = oqs_start(packed, packed.length())
  if handle < 0 {
    return {
      ..model,
      notice: operation_label(operation) + " could not start.",
    }
  }
  let mut job = new_job(operation, handle, files)
  if operation == "cloud-receive" {
    let input = @utf8.encode(model.link + "\n")
    if oqs_input(handle, input, input.length()) != 0 {
      oqs_stop(handle)
      job = {
        ..job,
        error: "Could not pass the share link to the downloader.",
      }
    }
  }
  let discovering = operation_group(operation) == "discovery"
  {
    ..model,
    jobs: model.jobs + [job],
    peers: if discovering {
      []
    } else {
      model.peers
    },
    peer: if discovering && model.peers.iter().any(p => p.id == model.peer) {
      ""
    } else {
      model.peer
    },
    peer_page: if discovering {
      0
    } else {
      model.peer_page
    },
    cloud_link: if operation == "cloud-send" {
      ""
    } else {
      model.cloud_link
    },
    notice: job.status,
  }
}

///|
fn stop_job(model : Model, handle : Int32) -> Model {
  let jobs = model.jobs.map(job => {
    if job.handle == handle && !job.stopping {
      oqs_stop(handle)
      {
        ..job,
        stopping: true,
        approval: false,
        progress: None,
        status: "Stopping…",
      }
    } else {
      job
    }
  })
  { ..model, jobs, }
}

///|
fn run(model : Model, request : String) -> Model {
  let operation = if request == "send-auto" {
    selected_send_operation(model)
  } else {
    request
  }
  if unavailable(model, operation) is Some(reason) {
    return { ..model, notice: reason, }
  }
  let args = command(model, operation).unwrap_or([])
  let executable = if operation == "choose-file" {
    model.picker
  } else {
    model.cli
  }
  guard command_args(executable, args) is Some(packed) else {
    return { ..model, notice: "Invalid launch configuration or arguments.", }
  }
  if operation.has_prefix("send-") &&
    active_job(model, "discovery") is Some(scan) {
    return {
      ..stop_job(model, scan.handle),
      queued: Some({ operation, packed, files: model.files, }),
      notice: "Stopping discovery before sending…",
    }
  }
  launch(model, operation, packed, model.files)
}

///|
fn update(model : Model, msg : Msg) -> (Model, @moui.Effect[Msg]) {
  let next = match msg {
    SelectTab(tab) => { ..model, tab, scroll: @core.Point::new(x=0.0, y=0.0), }
    Scroll(scroll) => { ..model, scroll, }
    Resized(window_width, window_height) =>
      { ..model, window_width, window_height, }
    ToggleTheme => { ..model, dark: !model.dark, }
    CopyLink => model
    LinkCopied(ok) =>
      {
        ..model,
        notice: if ok {
          "Share link copied."
        } else {
          "Clipboard unavailable."
        },
      }
    ToggleLogs => { ..model, logs_open: !model.logs_open, }
    ChooseFile => run(model, "choose-file")
    FilesDropped(paths) => { ..model, files: model.files + paths, }
    RemoveFile(index) => {
      let files = model.files.copy()
      if index >= 0 && index < files.length() {
        ignore(files.remove(index))
      }
      { ..model, files, }
    }
    ClearFiles => { ..model, files: [], }
    FilePathChanged(value) => { ..model, file_path: value, }
    AddFilePath =>
      if model.file_path.trim().length() == 0 {
        model
      } else {
        { ..model, files: model.files + [model.file_path], file_path: "", }
      }
    PeerChanged(value) | SelectPeer(value) => { ..model, peer: value, }
    DestinationChanged(value) => { ..model, destination: value, }
    LinkChanged(value) => { ..model, link: value, }
    PrevPeers => { ..model, peer_page: (model.peer_page - 1).max(0), }
    NextPeers =>
      {
        ..model,
        peer_page: (model.peer_page + 1).min(
          (model.peers.length() - 1).max(0) / 3,
        ),
      }
    Run(operation) => run(model, operation)
    Tick => poll(model)
    Answer(handle, accept) => {
      let mut notice = model.notice
      let jobs = model.jobs.map(job => {
        if job.handle != handle || !job.approval {
          return job
        }
        let answer = if accept { b"y\n" } else { b"n\n" }
        if oqs_input(handle, answer, answer.length()) == 0 {
          {
            ..job,
            approval: false,
            pin: "",
            status: if accept {
              "Approved · waiting for transfer"
            } else {
              "Transfer rejected"
            },
          }
        } else {
          notice = "Could not send the response. Try again or stop the transfer."
          job
        }
      })
      { ..model, jobs, notice, }
    }
    Stop(handle) => stop_job(model, handle)
    CancelQueued => { ..model, queued: None, notice: "Queued send cancelled.", }
  }
  (next, @moui.Effect::none())
}

///|
fn selected_send_operation(model : Model) -> String {
  for item in model.peers {
    if item.id == model.peer {
      if item.lan_id != "" {
        return "send-lan"
      }
      return "send-ble"
    }
  }
  if model.peer.contains(":") {
    "send-ble"
  } else {
    "send-lan"
  }
}

///|
fn selected_peer_display(model : Model) -> String {
  for item in model.peers {
    if item.id == model.peer {
      return if item.name == "" {
        if item.lan_id != "" {
          item.lan_id
        } else {
          item.ble_id
        }
      } else {
        item.name
      }
    }
  }
  model.peer
}

///|
fn integrate_device(
  peers : Array[Peer],
  medium : String,
  address : String,
  name : String,
  own : Bool,
  group : String,
  selected : String,
) -> String {
  if (medium != "lan" && medium != "ble") || address == "" {
    return selected
  }
  let usable_group = if group != "" && group != "-" { group } else { "" }
  let key = if usable_group != "" {
    "device:" + usable_group
  } else {
    medium + ":" + address
  }
  let mut matched = -1
  let mut by_address = -1
  for i = 0; i < peers.length(); i = i + 1 {
    let peer = peers[i]
    if peer.id == key {
      matched = i
    }
    if (medium == "ble" && peer.ble_id == address) ||
      (medium == "lan" && peer.lan_id == address) {
      by_address = i
    }
  }
  let mut selection = selected
  if matched >= 0 && by_address >= 0 && matched != by_address {
    let other = peers[by_address]
    let previous = peers[matched]
    peers[matched] = {
      ..previous,
      lan_id: if previous.lan_id != "" {
        previous.lan_id
      } else {
        other.lan_id
      },
      ble_id: if previous.ble_id != "" {
        previous.ble_id
      } else {
        other.ble_id
      },
      own_candidate: previous.own_candidate || other.own_candidate,
    }
    if selection == other.id {
      selection = previous.id
    }
    ignore(peers.remove(by_address))
    if by_address < matched {
      matched = matched - 1
    }
  }
  if matched < 0 {
    matched = by_address
  }
  if matched >= 0 {
    let previous = peers[matched]
    // Preserve a certificate-backed group when an update lacks identity data.
    let promoted_key = if usable_group != "" &&
      (
        previous.scan_group == "" ||
        (
          usable_group.has_prefix("cert:") &&
          !previous.scan_group.has_prefix("cert:")
        )
      ) {
      key
    } else {
      previous.id
    }
    if selection == previous.id {
      selection = promoted_key
    }
    peers[matched] = {
      id: promoted_key,
      scan_group: if promoted_key == key {
        usable_group
      } else {
        previous.scan_group
      },
      name: if name != "" {
        name
      } else {
        previous.name
      },
      own_candidate: previous.own_candidate || own,
      lan_id: if medium == "lan" {
        address
      } else {
        previous.lan_id
      },
      ble_id: if medium == "ble" {
        address
      } else {
        previous.ble_id
      },
    }
    return selection
  }
  if peers.length() < 20 {
    peers.push({
      id: key,
      name,
      own_candidate: own,
      scan_group: usable_group,
      lan_id: if medium == "lan" {
        address
      } else {
        ""
      },
      ble_id: if medium == "ble" {
        address
      } else {
        ""
      },
    })
  }
  selection
}

///|
pub fn program(
  environment : @services.AppEnvironment,
  resize~ : @moui.Subscription[Msg] = @moui.Subscription::none(),
) -> @moui.Program[Model, Msg] {
  @moui.Program::new(
    init=() => (initial(), @moui.Effect::none()),
    update=(model, msg) => {
      if msg is CopyLink && model.cloud_link != "" {
        (
          model,
          environment
          .services()
          .clipboard()
          .write_text(model.cloud_link)
          .effect(map=result => LinkCopied(result is Success(_))),
        )
      } else {
        update(model, msg)
      }
    },
    view~,
    subscriptions=model => {
      let poll = match environment.timer() {
        Some(timer) if !model.jobs.is_empty() =>
          timer.subscription(interval_ms=150.0, key="process-poll", map=_ => {
            Tick
          })
        _ => @moui.Subscription::none()
      }
      @moui.Subscription::batch([resize, poll])
    },
  )
}
