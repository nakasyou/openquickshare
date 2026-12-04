///|
let secret_service = "org.freedesktop.secrets"

///|
let secret_root = "/org/freedesktop/secrets"

///|
let secret_collection = "/org/freedesktop/secrets/aliases/default"

///|
/// A Secret Service session. This uses the local user's session bus.
pub struct SecretStore {
  bus : @bluez.SystemBus
  session : String
}

///|
pub async fn SecretStore::open() -> SecretStore {
  let bus = @bluez.SystemBus::connect_session()
  errdefer bus.close()
  let encoder = @dbus.Encoder::new()
  encoder.string("plain")
  encoder.variant_string("")
  let body = bus.call(
    secret_service,
    secret_root,
    "org.freedesktop.Secret.Service",
    "OpenSession",
    encoder.finish(),
    "sv",
  )
  let values = match @bluez.decode_values(body, "vo") {
    Ok(v) => v
    Err(e) => raise GoogleError(e)
  }
  guard values is [_, @bluez.StringValue(session)] && session != "/" else {
    raise GoogleError("failed to open Secret Service session")
  }
  { bus, session, }
}

///|
pub async fn SecretStore::close(self : SecretStore) -> Unit {
  defer self.bus.close()
  ignore(
    self.bus.call(
      secret_service,
      self.session,
      "org.freedesktop.Secret.Session",
      "Close",
      b"",
      "",
    ),
  )
}

///|
fn secret_query(service : String, username : String) -> Bytes {
  let encoder = @dbus.Encoder::new()
  encoder.array_with(8, fn(entries) {
    entries.struct_with(fn(e) {
      e.string("service")
      e.string(service)
    })
    entries.struct_with(fn(e) {
      e.string("username")
      e.string(username)
    })
  })
  encoder.finish()
}

///|
/// Look up an existing Python-compatible keyring entry. No secret is printed.
pub async fn SecretStore::get(
  self : SecretStore,
  service : String,
  username : String,
) -> String? {
  let body = self.bus.call(
    secret_service,
    secret_collection,
    "org.freedesktop.Secret.Collection",
    "SearchItems",
    secret_query(service, username),
    "a{ss}",
  )
  let values = match @bluez.decode_values(body, "ao") {
    Ok(v) => v
    Err(e) => raise GoogleError(e)
  }
  guard values is [@bluez.ArrayValue(items)] else {
    raise GoogleError("invalid Secret Service search response")
  }
  if items.is_empty() {
    return None
  }
  guard items[0] is @bluez.StringValue(path) else {
    raise GoogleError("invalid Secret Service item")
  }
  let encoder = @dbus.Encoder::new()
  encoder.string(self.session)
  let result = self.bus.call(
    secret_service,
    path,
    "org.freedesktop.Secret.Item",
    "GetSecret",
    encoder.finish(),
    "o",
  )
  let decoded = match @bluez.decode_values(result, "(oayays)") {
    Ok(v) => v
    Err(e) => raise GoogleError(e)
  }
  guard decoded
    is [
      @bluez.StructValue(
        [
          @bluez.StringValue(session),
          @bluez.ArrayValue(parameters),
          @bluez.ArrayValue(data),
          @bluez.StringValue(_),
        ],
      ),
    ] &&
    session == self.session &&
    parameters.is_empty() else {
    raise GoogleError("invalid Secret Service response")
  }
  let bytes : Array[Byte] = []
  for item in data {
    guard item is @bluez.ByteValue(byte) else {
      raise GoogleError("invalid Secret Service secret")
    }
    bytes.push(byte)
  }
  let text = @utf8.decode(Bytes::from_array(bytes)) catch {
    _ => raise GoogleError("invalid secret encoding")
  }
  Some(text)
}

///|
/// Store a secret in the default desktop collection, replacing a matching item.
pub async fn SecretStore::put(
  self : SecretStore,
  service : String,
  username : String,
  secret : String,
) -> Unit {
  if secret == "" {
    raise GoogleError("refusing to store an empty secret")
  }
  let encoder = @dbus.Encoder::new()
  encoder.array_with(8, fn(properties) {
    properties.struct_with(fn(entry) {
      entry.string("org.freedesktop.Secret.Item.Label")
      entry.variant_string("OpenQuickShare: \{service}")
    })
    properties.struct_with(fn(entry) {
      entry.string("org.freedesktop.Secret.Item.Attributes")
      entry.variant_with("a{ss}", fn(value) {
        value.array_with(8, fn(attributes) {
          attributes.struct_with(fn(a) {
            a.string("service")
            a.string(service)
          })
          attributes.struct_with(fn(a) {
            a.string("username")
            a.string(username)
          })
          attributes.struct_with(fn(a) {
            a.string("application")
            a.string("Python keyring library")
          })
        })
      })
    })
  })
  encoder.struct_with(fn(item) {
    item.string(self.session)
    item.array_with(1, fn(_) { () })
    item.array_with(1, fn(data) {
      for byte in @utf8.encode(secret) {
        data.byte(byte)
      }
    })
    item.string("text/plain")
  })
  encoder.bool(true)
  let body = self.bus.call(
    secret_service,
    secret_collection,
    "org.freedesktop.Secret.Collection",
    "CreateItem",
    encoder.finish(),
    "a{sv}(oayays)b",
  )
  let values = match @bluez.decode_values(body, "oo") {
    Ok(v) => v
    Err(e) => raise GoogleError(e)
  }
  guard values is [@bluez.StringValue(path), @bluez.StringValue(prompt)] &&
    path != "/" &&
    prompt == "/" else {
    raise GoogleError("Secret Service requires interactive unlock")
  }
}

///|
/// Delete a matching entry; returns false when it does not exist.
pub async fn SecretStore::delete(
  self : SecretStore,
  service : String,
  username : String,
) -> Bool {
  let body = self.bus.call(
    secret_service,
    secret_collection,
    "org.freedesktop.Secret.Collection",
    "SearchItems",
    secret_query(service, username),
    "a{ss}",
  )
  let values = match @bluez.decode_values(body, "ao") {
    Ok(v) => v
    Err(e) => raise GoogleError(e)
  }
  guard values is [@bluez.ArrayValue(items)] else {
    raise GoogleError("invalid Secret Service search response")
  }
  if items.is_empty() {
    return false
  }
  guard items[0] is @bluez.StringValue(path) else {
    raise GoogleError("invalid Secret Service item")
  }
  let response = self.bus.call(
    secret_service, path, "org.freedesktop.Secret.Item", "Delete", b"", "",
  )
  let decoded = match @bluez.decode_values(response, "o") {
    Ok(v) => v
    Err(e) => raise GoogleError(e)
  }
  guard decoded is [@bluez.StringValue(prompt)] && prompt == "/" else {
    raise GoogleError("Secret Service requires interactive unlock")
  }
  true
}
