///|
using @views {
  button,
  column,
  container,
  row,
  text,
  text_field,
  scroll_view,
  flow,
}

///|
fn qr_view(link : String) -> @moui.View[Msg] {
  if link == "" {
    return text("Preparing QR code…", role=Caption)
  }
  let qr = @qrc.encode_medium(link)
  let size = qr.size()
  @views.canvas(
    measure=constraints => {
      constraints.constrain(@core.Size::new(width=230.0, height=230.0))
    },
    draw=(ctx, frame) => {
      @views.fill_rect(ctx, frame, @core.Color::white())
      let cell = frame.size.width.min(frame.size.height) /
        (size + 8).to_double()
      for y = 0; y < size; y = y + 1 {
        for x = 0; x < size; x = x + 1 {
          if qr.is_black(x, y) {
            @views.fill_rect(
              ctx,
              @core.Rect::new(
                x=frame.origin.x + (x + 4).to_double() * cell,
                y=frame.origin.y + (y + 4).to_double() * cell,
                width=cell + 0.2,
                height=cell + 0.2,
              ),
              @core.Color::black(),
            )
          }
        }
      }
    },
    semantics_label="Nearby sharing QR code",
  )
}

///|
fn surface_color(model : Model) -> @core.Color {
  @core.Color::from_argb(if model.dark { 0xff24212c } else { 0xfff0ebf7 })
}

///|
fn accent_surface(model : Model) -> @core.Color {
  @core.Color::from_argb(if model.dark { 0xff343040 } else { 0xffe6dff1 })
}

///|
fn section(
  model : Model,
  width : Double,
  items : Array[@moui.View[Msg]],
) -> @moui.View[Msg] {
  container(
    column(items, spacing=10.0, align=Start).frame(
      width=(width - 2.0 * card_padding).max(0.0),
    ),
    width~,
    padding=card_padding,
    background=surface_color(model),
    corner_radius=24.0,
  )
}

///|
fn icon_color(model : Model) -> @core.Color {
  @core.Color::from_argb(if model.dark { 0xffe8e0f1 } else { 0xff494153 })
}

///|
fn glyph(model : Model, name : String, size : Double) -> @moui.View[Msg] {
  @views.lucide_icon(name, size~, color=icon_color(model)).hide_semantics()
}

///|
fn bluetooth_icon(model : Model, size : Double) -> @moui.View[Msg] {
  @views.icon_svg(
    "<svg viewBox=\"0 0 24 24\"><path d=\"M7 7l10 10-5 5V2l5 5L7 17\"/></svg>",
    size~,
    color=icon_color(model),
    label="Bluetooth",
  ).hide_semantics()
}

///|
fn heading(model : Model, label : String, symbol : String) -> @moui.View[Msg] {
  row(
    [glyph(model, symbol, 20.0), text(label, role=Title)],
    spacing=10.0,
    align=Center,
  )
}

///|
fn helper(message : String, width~ : Double) -> @moui.View[Msg] {
  text(message, role=Caption, width~, align=TextStart, wrap=true)
}

///|
fn action(
  model : Model,
  label : String,
  operation : String,
  variant~ : @style.ButtonVariant = Tonal,
  icon? : @style.IconName,
  width? : Double,
) -> @moui.View[Msg] {
  let actual = if operation == "send-auto" {
    selected_send_operation(model)
  } else {
    operation
  }
  let active = active_job(model, operation_group(actual))
  let (label, click, variant) = if active is Some(job) &&
    job.operation == actual {
    if job.stopping {
      ("Stopping…", None, @style.ButtonVariant::Tonal)
    } else {
      ("Stop " + label, Some(Stop(job.handle)), @style.ButtonVariant::Tonal)
    }
  } else if unavailable(model, actual) is Some(_) {
    (label, None, variant)
  } else {
    (label, Some(Run(operation)), variant)
  }
  let style = if click is None {
    let state : @style.ControlStateStyle = {
      foreground: @core.Color::from_argb(
        if model.dark {
          0xffb1a7bc
        } else {
          0xff665c70
        },
      ),
      background: @core.Brush::solid(
        @core.Color::from_argb(if model.dark { 0xff312b3b } else { 0xffe6dfed }),
      ),
      border: None,
      radius: 100.0,
      shadow: None,
      bottom_border_only: false,
      inner_focus_border: None,
    }
    Some(
      @style.ButtonStyle::new(
        normal=state,
        hovered=state,
        pressed=state,
        disabled=state,
      ),
    )
  } else {
    None
  }
  button(label, on_click?=click, variant~, style?, icon~, width?, height=40.0).disabled(
    disabled=click is None,
  )
}

///|
fn file_controls(
  model : Model,
  width : Double,
  extra~ : Array[@moui.View[Msg]] = [],
) -> @moui.View[Msg] {
  let inner = (width - 2.0 * card_padding).max(0.0)
  let has_files = !model.files.is_empty()
  let controls_width = if has_files { 238.0 } else { 146.0 }
  let header = [
    row(
      [
        heading(model, "Files", "file-text"),
        text("\{model.files.length()} selected", role=Caption),
      ],
      align=Center,
      spacing=12.0,
    ).frame(min_width=(inner - controls_width - 12.0).max(0.0), height=40.0),
    button(
      if active_job(model, "choose-file") is Some(_) {
        "Dialog open"
      } else {
        "Browse files"
      },
      on_click?=if unavailable(model, "choose-file") is None {
        Some(ChooseFile)
      } else {
        None
      },
      variant=Tonal,
      icon=Some(FolderOpen),
      width=146.0,
      height=40.0,
    ),
  ]
  if has_files {
    header.push(
      button(
        "Clear",
        on_click=ClearFiles,
        variant=Ghost,
        icon=Some(Trash),
        width=80.0,
        height=40.0,
      ),
    )
  }
  let items = [flow(header, width=inner, spacing=12.0)]
  if model.files.is_empty() {
    items.push(
      container(
        row(
          [glyph(model, "file-text", 20.0), text("Drop files here", role=Label)],
          spacing=8.0,
          justify=Center,
          align=Center,
        ),
        width=inner,
        height=66.0,
        background=@core.Color::from_argb(
          if model.dark {
            0xff302a3b
          } else {
            0xffe9e1f4
          },
        ),
        corner_radius=16.0,
      ).on_file_drop((paths, _) => FilesDropped(paths)),
    )
  }
  for index, path in model.files {
    items.push(
      container(
        row(
          [
            @views.icon(File, size=18.0, color=icon_color(model)).hide_semantics(),
            text(basename(path), width=(inner - 151.0).max(0.0), wrap=true).semantics_description(
              path,
            ),
            button(
              "Remove",
              on_click=RemoveFile(index),
              icon=Some(Close),
              variant=Ghost,
              width=105.0,
              height=36.0,
            ),
          ],
          spacing=8.0,
          align=Center,
        ),
        background=accent_surface(model),
        width=inner,
        padding=6.0,
        corner_radius=14.0,
      ),
    )
  }
  items.push(
    row(
      [
        text_field(
          model.file_path,
          on_input=value => FilePathChanged(value),
          on_submit=Some(AddFilePath),
          placeholder="Enter a file path",
          width=(inner - 102.0).max(0.0),
          height=40.0,
        ),
        button(
          "Add",
          on_click?=if model.file_path.trim().length() > 0 {
            Some(AddFilePath)
          } else {
            None
          },
          variant=Outline,
          icon=Some(Plus),
          width=92.0,
        ).disabled(disabled=model.file_path.trim() == ""),
      ],
      spacing=10.0,
      align=Center,
    ),
  )
  if model.picker == "" {
    items.push(
      helper(
        "File picker unavailable. Drop files or enter a path.",
        width=inner,
      ),
    )
  }
  items.append(extra)
  section(model, width, items)
}

///|
fn send_view(model : Model, width : Double) -> @moui.View[Msg] {
  let inner = (width - 2.0 * card_padding).max(0.0)
  let items = [
    heading(model, "Nearby devices", "wifi"),
    flow(
      [
        action(model, "Search", "find", icon=Search, width=150.0),
        text_field(
          selected_peer_display(model),
          on_input=value => PeerChanged(value),
          placeholder="Endpoint ID or Bluetooth address",
          width=if inner < 440.0 { inner } else { inner - 160.0 },
          height=40.0,
        ),
      ],
      spacing=10.0,
      width=inner,
    ),
  ]
  if model.peers.is_empty() {
    items.push(
      helper(
        if active_job(model, "discovery") is Some(_) {
          "Searching. Keep the receiving device visible."
        } else {
          "Search for a receiver or enter its address."
        },
        width=inner,
      ),
    )
  }
  let start = model.peer_page * 3
  for index = start
      index < (start + 3).min(model.peers.length())
      index = index + 1 {
    let peer = model.peers[index]
    let route = if peer.lan_id != "" && peer.ble_id != "" {
      "Wi-Fi + Bluetooth"
    } else if peer.lan_id != "" {
      "Wi-Fi"
    } else {
      "Bluetooth"
    }
    let name = if peer.name != "" {
      peer.name
    } else if peer.lan_id != "" {
      peer.lan_id
    } else {
      peer.ble_id
    }
    let selected = peer.id == model.peer
    items.push(
      row(
        [
          glyph(model, "phone", 18.0),
          if peer.lan_id != "" {
            glyph(model, "wifi", 18.0)
          } else {
            bluetooth_icon(model, 18.0)
          },
          if peer.lan_id != "" && peer.ble_id != "" {
            bluetooth_icon(model, 18.0)
          } else {
            text("", width=18.0)
          },
          text(
            name +
            " · " +
            route +
            (if peer.own_candidate { " · Possibly yours" } else { "" }),
            width=(inner - 200.0).max(0.0),
            align=TextStart,
            wrap=true,
          ),
          button(
            if selected {
              "Selected"
            } else {
              "Select"
            },
            on_click=SelectPeer(peer.id),
            variant=if selected { Tonal } else { Outline },
            icon=if selected { Some(Check) } else { None },
            width=114.0,
          )
          .semantics_description(name)
          .semantics_selected(selected~),
        ],
        spacing=8.0,
        align=Center,
      ),
    )
  }
  if model.peers.length() > 3 {
    items.push(
      flow(
        [
          button(
            "Previous",
            on_click?=if model.peer_page > 0 { Some(PrevPeers) } else { None },
            variant=Ghost,
            icon=Some(ChevronLeft),
          ),
          helper(
            "Page \{model.peer_page + 1} of \{(model.peers.length() + 2) / 3}",
            width=100.0,
          ),
          button(
            "Next",
            on_click?=if (model.peer_page + 1) * 3 < model.peers.length() {
              Some(NextPeers)
            } else {
              None
            },
            variant=Ghost,
            icon=Some(ChevronRight),
          ),
        ],
        spacing=8.0,
        width=inner,
      ),
    )
  }
  if model.queued is Some(_) {
    items.push(
      button(
        "Cancel queued send",
        on_click=CancelQueued,
        variant=Outline,
        icon=Some(Close),
      ),
    )
  } else {
    items.push(
      flow(
        [
          action(
            model,
            "Send",
            "send-auto",
            variant=Primary,
            icon=ArrowRight,
            width=156.0,
          ),
          action(
            model,
            "Share with QR",
            "qr-send",
            variant=Outline,
            icon=Link,
            width=168.0,
          ),
        ],
        width=inner,
        spacing=10.0,
      ),
    )
    if !(active_job(model, "nearby") is Some(job) &&
      !job.operation.has_prefix("receive-")) &&
      unavailable(model, selected_send_operation(model)) is Some(reason) {
      items.push(helper(reason, width=inner))
    }
  }
  let sections = []
  if active_job(model, "nearby") is Some(job) && job.operation == "qr-send" {
    sections.push(
      section(model, width, [
        heading(model, "Share with QR", "grid-3x3"),
        helper("Scan the code on the receiving Android device.", width=inner),
        qr_view(model.qr_link),
      ]),
    )
  }
  sections.push(file_controls(model, width))
  sections.push(section(model, width, items))
  column(sections, spacing=14.0, align=Start)
}

///|
fn destination_field(model : Model, width : Double) -> @moui.View[Msg] {
  text_field(
    model.destination,
    on_input=value => DestinationChanged(value),
    placeholder="Destination folder",
    width~,
    height=42.0,
  )
}

///|
fn receive_view(model : Model, width : Double) -> @moui.View[Msg] {
  let inner = (width - 2.0 * card_padding).max(0.0)
  let items = [
    heading(model, "Receive nearby", "wifi"),
    helper(
      "Stay visible to nearby devices while you use other tabs.",
      width=inner,
    ),
    text("Save to", role=Body),
    destination_field(model, inner),
    flow(
      [
        action(
          model,
          "Receive via LAN",
          "receive-lan",
          variant=Primary,
          icon=Lucide("wifi"),
          width=220.0,
        ),
        action(
          model,
          "Receive via Bluetooth",
          "receive-ble",
          variant=Outline,
          icon=Lucide("bluetooth"),
          width=252.0,
        ),
      ],
      spacing=10.0,
      width=inner,
    ),
  ]
  if active_job(model, "nearby") is Some(job) &&
    job.operation.has_prefix("receive-") {
    items.push(
      helper("Stop this listener before switching transports.", width=inner),
    )
  } else if unavailable(model, "receive-lan") is Some(reason) {
    items.push(helper(reason, width=inner))
  }
  column(
    [
      section(model, width, items),
      section(model, width, [
        heading(model, "How receiving works", "info"),
        row(
          [
            glyph(model, "wifi", 18.0),
            text("LAN", role=Label, width=88.0, align=TextStart),
            helper(
              "Connect both devices to the same local network.",
              width=(inner - 122.0).max(0.0),
            ),
          ],
          spacing=8.0,
          align=Center,
        ),
        row(
          [
            bluetooth_icon(model, 18.0),
            text("Bluetooth", role=Label, width=88.0, align=TextStart),
            helper(
              "Enable Bluetooth and keep the devices close.",
              width=(inner - 122.0).max(0.0),
            ),
          ],
          spacing=8.0,
          align=Center,
        ),
        row(
          [
            glyph(model, "shield", 18.0),
            text("Approval", role=Label, width=88.0, align=TextStart),
            helper(
              "Verified same-account devices are accepted automatically.",
              width=(inner - 122.0).max(0.0),
            ),
          ],
          spacing=8.0,
          align=Center,
        ),
      ]),
    ],
    spacing=14.0,
    align=Start,
  )
}

///|
fn cloud_view(model : Model, width : Double) -> @moui.View[Msg] {
  let inner = (width - 2.0 * card_padding).max(0.0)
  let create = action(
    model,
    "Create link",
    "cloud-send",
    variant=Primary,
    icon=Link,
    width=170.0,
  )
  let share = [
    if active_job(model, "cloud-send") is None &&
      unavailable(model, "cloud-send") is Some(reason) {
      flow(
        [
          create,
          helper(
            reason,
            width=if inner >= 440.0 { inner - 182.0 } else { inner },
          ),
        ],
        width=inner,
        spacing=12.0,
      )
    } else {
      create
    },
  ]
  if model.cloud_link != "" {
    share.push(helper(model.cloud_link, width=inner))
    share.push(
      button(
        "Copy link",
        on_click=CopyLink,
        variant=Tonal,
        icon=Some(Clipboard),
      ),
    )
  }
  let download_action = action(
    model,
    "Download files",
    "cloud-receive",
    variant=Primary,
    icon=Lucide("download"),
    width=180.0,
  )
  let download = [
    heading(model, "Receive from a link", "link"),
    text_field(
      model.link,
      on_input=value => LinkChanged(value),
      placeholder="Quick Share link",
      width=inner,
      height=42.0,
    ),
    destination_field(model, inner),
    if active_job(model, "cloud-receive") is None &&
      unavailable(model, "cloud-receive") is Some(reason) {
      flow(
        [
          download_action,
          helper(
            reason,
            width=if inner >= 440.0 { inner - 192.0 } else { inner },
          ),
        ],
        spacing=12.0,
        width=inner,
      )
    } else {
      download_action
    },
  ]
  column(
    [file_controls(model, width, extra=share), section(model, width, download)],
    spacing=14.0,
    align=Start,
  )
}

///|
fn account_view(model : Model, width : Double) -> @moui.View[Msg] {
  let inner = (width - 2.0 * card_padding).max(0.0)
  let items = [heading(model, "Google account", "user")]
  if model.account_id != "" {
    items.push(text("Nearby account ID"))
    items.push(helper(model.account_id, width=inner))
  }
  if model.capabilities != "" {
    items.push(helper("Capabilities · " + model.capabilities, width=inner))
  }
  items.push(
    flow(
      [
        action(
          model,
          "Sign in",
          "auth",
          variant=Primary,
          icon=ArrowRight,
          width=155.0,
        ),
        action(model, "Check account", "account-info", icon=Info, width=195.0),
      ],
      spacing=10.0,
      width=inner,
    ),
  )
  items.push(
    flow(
      [
        action(
          model,
          "Register this PC",
          "register",
          variant=Outline,
          icon=Plus,
          width=200.0,
        ),
        action(
          model,
          "Sync certificates",
          "certificates",
          variant=Outline,
          icon=Refresh,
          width=200.0,
        ),
      ],
      spacing=10.0,
      width=inner,
    ),
  )
  if active_job(model, "account") is Some(_) {
    items.push(
      helper(
        "Finish or stop this account action to start another.",
        width=inner,
      ),
    )
  } else if unavailable(model, "account-info") is Some(reason) {
    items.push(helper(reason, width=inner))
  }
  let status = [
    heading(model, "Account status", "shield"),
    account_row(
      model,
      inner,
      "Sign-in status",
      "user",
      if model.signed_in {
        "Signed in"
      } else {
        "Not checked"
      },
      model.signed_in,
    ),
    account_row(
      model,
      inner,
      "Device registration",
      "settings",
      if model.device_registered {
        "Registered"
      } else {
        "Not checked"
      },
      model.device_registered,
    ),
    account_row(
      model,
      inner,
      "Certificates",
      "refresh-cw",
      if model.certificates_synced {
        "Synced"
      } else {
        "Not checked"
      },
      model.certificates_synced,
    ),
  ]
  if model.account_status != "" && model.account_status != "Signed in" {
    status.push(helper(model.account_status, width=inner))
  }
  column(
    [section(model, width, items), section(model, width, status)],
    spacing=14.0,
    align=Start,
  )
}

///|
fn account_row(
  model : Model,
  width : Double,
  label : String,
  icon : String,
  status : String,
  confirmed : Bool,
) -> @moui.View[Msg] {
  row(
    [
      glyph(model, icon, 18.0),
      text(label, width=(width - 186.0).max(0.0), align=TextStart, wrap=true),
      container(
        row(
          [
            glyph(model, if confirmed { "check" } else { "clock" }, 15.0),
            text(status, role=Caption),
          ],
          spacing=8.0,
          align=Center,
          justify=Center,
        ),
        width=148.0,
        height=32.0,
        padding=0.0,
        background=accent_surface(model),
        corner_radius=100.0,
      ),
    ],
    spacing=10.0,
    align=Center,
  )
}

///|
fn job_icon(operation : String) -> String {
  match operation_group(operation) {
    "choose-file" => "folder-open"
    "discovery" => "search"
    "nearby" =>
      if operation.has_prefix("receive-") {
        "download"
      } else {
        "send"
      }
    "cloud-send" => "upload"
    "cloud-receive" => "download"
    _ => "user"
  }
}

///|
fn activity_view(model : Model, width : Double) -> @moui.View[Msg] {
  let inner = (width - 2.0 * card_padding).max(0.0)
  let items = [heading(model, "Activity", "activity")]
  let count = model.jobs.length()
  let current = match count {
    0 => "Ready to share"
    1 => "1 active task"
    _ => "\{count} active tasks"
  }
  items.push(
    container(
      row(
        [
          glyph(model, if count == 0 { "check" } else { "activity" }, 18.0),
          text(current, role=Label),
        ],
        spacing=10.0,
        align=Center,
      ),
      width=inner,
      padding=12.0,
      background=accent_surface(model),
      corner_radius=14.0,
    ).semantics_live(Polite),
  )
  let listener = match active_job(model, "nearby") {
    Some(job) if job.operation == "receive-lan" => "LAN listener active"
    Some(job) if job.operation == "receive-ble" => "Bluetooth listener active"
    _ => "Nearby listening is off"
  }
  items.push(
    row(
      [
        glyph(model, "wifi", 16.0),
        helper(listener, width=(inner - 24.0).max(0.0)),
      ],
      spacing=8.0,
      align=Center,
    ),
  )
  if model.notice != "Ready to share" {
    items.push(helper(model.notice, width=inner).semantics_live(Polite))
  } else {
    items.push(
      helper(
        "Transfer progress and approval requests appear here.",
        width=inner,
      ),
    )
  }
  for job in model.jobs {
    if job.approval {
      let prompt = if job.pin == "" {
        "Confirm the PIN"
      } else {
        "Confirm PIN · " + job.pin
      }
      items.push(
        container(
          column(
            [
              heading(model, prompt, "shield"),
              helper(
                "Compare the code on both devices.",
                width=(inner - 16.0).max(0.0),
              ),
              flow(
                [
                  button(
                    "Approve",
                    on_click=Answer(job.handle, true),
                    icon=Some(Check),
                  ),
                  button(
                    "Reject",
                    on_click=Answer(job.handle, false),
                    variant=Outline,
                    icon=Some(Close),
                  ),
                ],
                width=(inner - 16.0).max(0.0),
                spacing=8.0,
              ),
            ],
            spacing=5.0,
            align=Start,
          ),
          width=inner,
          padding=8.0,
          background=accent_surface(model),
          corner_radius=16.0,
        ),
      )
    }
  }
  for job in model.jobs {
    items.push(
      row(
        [
          glyph(model, job_icon(job.operation), 17.0),
          text(
            operation_label(job.operation),
            width=(inner - 105.0).max(0.0),
            wrap=true,
          ),
          button(
            "Stop",
            on_click?=if job.stopping { None } else { Some(Stop(job.handle)) },
            variant=Ghost,
            icon=Some(Close),
            width=76.0,
            height=32.0,
          ),
        ],
        spacing=6.0,
        align=Center,
      ),
    )
    items.push(
      helper(if job.error != "" { job.error } else { job.status }, width=inner),
    )
    if job.progress is Some(percent) {
      if job.filename != "" {
        items.push(helper(job.filename, width=inner))
      }
      items.push(
        @views.progress(
          percent.to_double() / 100.0,
          label="File transfer progress",
          value_text=job.status,
          width=inner,
          height=8.0,
        ),
      )
    }
    if job.operation == "qr-send" && model.tab != Send {
      items.push(
        button(
          "Show QR code",
          on_click=SelectTab(Send),
          variant=Tonal,
          icon=Some(Link),
        ),
      )
    }
  }
  container(
    column(items, spacing=12.0, align=Start),
    width~,
    padding=card_padding,
    background=surface_color(model),
    corner_radius=24.0,
  )
}

///|
fn nav(
  label : String,
  tab : Tab,
  current : Tab,
  width : Double,
) -> @moui.View[Msg] {
  let icon = match tab {
    Send => "send"
    Receive => "download"
    Cloud => "link"
    Account => "user"
  }
  button(
    label,
    on_click=SelectTab(tab),
    icon=Some(Lucide(icon)),
    variant=if tab == current { Tonal } else { Ghost },
    width~,
    height=42.0,
  ).semantics_selected(selected=tab == current)
}

///|
fn view(model : Model) -> @moui.View[Msg] {
  let layout = responsive_layout(model.window_width)
  let content = match model.tab {
    Send => send_view(model, layout.main)
    Receive => receive_view(model, layout.main)
    Cloud => cloud_view(model, layout.main)
    Account => account_view(model, layout.main)
  }
  let scheme : @core.ColorScheme = if model.dark { Dark } else { Light }
  let spec = if model.dark {
    @core.ThemeSpec::minimal_dark()
  } else {
    @core.ThemeSpec::minimal_light()
  }
  let palette = @core.ColorPalette::from_seed(
    primary=@core.Color::from_argb(
      if model.dark {
        0xffcbbaff
      } else {
        0xff654c9e
      },
    ),
    scheme,
    background=@core.Color::from_argb(
      if model.dark {
        0xff15131a
      } else {
        0xfffaf8ff
      },
    ),
    surface=@core.Color::from_argb(
      if model.dark {
        0xff24212c
      } else {
        0xfff1ecf8
      },
    ),
    outline=@core.Color::from_argb(
      if model.dark {
        0xff9c90a8
      } else {
        0xff776d82
      },
    ),
    muted=@core.Color::from_argb(
      if model.dark {
        0xffc9bfd3
      } else {
        0xff5e5468
      },
    ),
    surface_variant=@core.Color::from_argb(
      if model.dark {
        0xff343040
      } else {
        0xffe8e0f1
      },
    ),
  )
  let base_theme = @core.resolve_theme(spec, scheme)
  let typography = base_theme.typography
  let theme = base_theme
    .with_typography({
      ..typography,
      headline: { ..typography.headline, size: 24.0, weight: 550, },
      title: { ..typography.title, size: 20.0, weight: 550, },
      caption: { ..typography.caption, size: 14.0, },
      control: { ..typography.control, size: 15.0, weight: 500, },
    })
    .with_palette(palette)
    .with_radius_scale({ sm: 12.0, md: 20.0, lg: 24.0, pill: 100.0, })
  let activity = activity_view(model, layout.activity)
  let body = if layout.mode == Compact {
    column([content, activity], spacing=14.0, align=Start)
  } else {
    row([content, activity], spacing=column_gap, align=Start)
  }
  let nav_columns = if layout.width < 540.0 { 2.0 } else { 4.0 }
  let tab_width = ((layout.width - (nav_columns - 1.0) * 6.0) / nav_columns).floor()
  let receive = match active_job(model, "nearby") {
    Some(job) if job.operation.has_prefix("receive-") && tab_width >= 145.0 =>
      "Receive · Active"
    _ => "Receive"
  }
  let header = container(
    flow(
      [
        row(
          [glyph(model, "share-2", 24.0), text("OpenQuickShare", role=Headline)],
          spacing=10.0,
          align=Center,
        ).frame(min_width=(layout.width - 174.0).max(0.0)),
        button(
          if model.dark {
            "Light mode"
          } else {
            "Dark mode"
          },
          on_click=ToggleTheme,
          variant=Tonal,
          icon=Some(Lucide(if model.dark { "sun" } else { "moon" })),
          width=140.0,
        ),
      ],
      width=(layout.width - 24.0).max(0.0),
      spacing=10.0,
    ),
    width=layout.width,
    padding=12.0,
    background=palette.surface,
    corner_radius=20.0,
  )
  let items = [
    header,
    flow(
      [
        nav("Send", Send, model.tab, tab_width),
        nav(receive, Receive, model.tab, tab_width),
        nav("Links", Cloud, model.tab, tab_width),
        nav("Account", Account, model.tab, tab_width),
      ],
      width=layout.width,
      spacing=6.0,
    ),
    body,
    button(
      "Details & logs",
      on_click=ToggleLogs,
      variant=Ghost,
      icon=if model.logs_open { Some(ChevronDown) } else { Some(ChevronRight) },
      height=34.0,
    ).semantics_expanded(expanded=model.logs_open),
  ]
  if model.logs_open {
    let log_width = (layout.width - 20.0).max(0.0)
    let lines = if model.log.is_empty() {
      [helper("No CLI output yet.", width=log_width)]
    } else {
      model.log.map(line => helper(line, width=log_width))
    }
    items.push(
      container(
        column(lines, spacing=3.0, align=Start),
        width=layout.width,
        padding=10.0,
        background=surface_color(model),
        corner_radius=16.0,
      ),
    )
  }
  scroll_view(
    column(
      [
        column(items, spacing=10.0, align=Start)
        .frame(width=layout.width)
        .padding(16.0),
      ],
      align=Center,
    ).frame(width=model.window_width),
    width=model.window_width,
    height=model.window_height,
    offset=model.scroll,
    on_scroll=Some(point => Scroll(point)),
    shows_indicator=true,
  )
  .background(palette.background)
  .theme(theme)
}
