///|
pub(all) struct WindowsClient {
  id : String
  secret : String
}

///|
fn oauth_client_char(v : Int32) -> Bool {
  (v >= 48 && v <= 57) || (v >= 97 && v <= 122) || v == 45
}

///|
/// Extract the unique Windows desktop OAuth client pair from the provided executable.
/// Do not print the returned secret or embed it in the application.
pub fn windows_oauth_client(
  executable : Bytes,
) -> Result[WindowsClient, String] {
  let suffix = b".apps.googleusercontent.com\x00GOCSPX-"
  let mut found : WindowsClient? = None
  for i = 0; i + suffix.length() <= executable.length(); i = i + 1 {
    let mut matches = true
    for j = 0; j < suffix.length(); j = j + 1 {
      if executable[i + j] != suffix[j] {
        matches = false
        break
      }
    }
    if !matches {
      continue
    }
    let mut start = i
    while start > 0 && oauth_client_char(executable[start - 1].to_int()) {
      start -= 1
    }
    let mut dash = start
    while dash < i &&
          executable[dash].to_int() >= 48 &&
          executable[dash].to_int() <= 57 {
      dash += 1
    }
    if dash == start || dash >= i || executable[dash] != b'-' || dash + 1 == i {
      continue
    }
    let secret_start = i + suffix.length() - 7
    let mut end = i + suffix.length()
    while end < executable.length() {
      let c = executable[end].to_int()
      if !((c >= 48 && c <= 57) ||
        (c >= 65 && c <= 90) ||
        (c >= 97 && c <= 122) ||
        c == 45 ||
        c == 95) {
        break
      }
      end += 1
    }
    if end == i + suffix.length() ||
      end >= executable.length() ||
      executable[end] != b'\x00' {
      continue
    }
    if found is Some(_) {
      return Err("multiple OAuth clients found")
    }
    let id = @utf8.decode(executable[start:i + suffix.length() - 8]) catch {
      _ => return Err("invalid OAuth client ID")
    }
    let secret = @utf8.decode(executable[secret_start:end]) catch {
      _ => return Err("invalid OAuth client secret")
    }
    found = Some({ id, secret, })
  }
  match found {
    Some(client) => Ok(client)
    None => Err("OAuth client not found")
  }
}
