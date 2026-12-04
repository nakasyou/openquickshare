///|
/// An OAuth PKCE request. The state and verifier must remain private to the session.
pub struct OAuthAttempt {
  client_id : String
  redirect_uri : String
  state : String
  verifier : String
  scopes : Array[String]
}

///|
fn form_encode(value : String) -> String {
  let result = StringBuilder()
  for byte in @utf8.encode(value) {
    let v = byte.to_int()
    if (v >= 65 && v <= 90) ||
      (v >= 97 && v <= 122) ||
      (v >= 48 && v <= 57) ||
      v == 45 ||
      v == 46 ||
      v == 95 ||
      v == 126 {
      result.write_char(v.unsafe_to_char())
    } else if v == 32 {
      result.write_char('+')
    } else {
      let alphabet = b"0123456789ABCDEF"
      result.write_char('%')
      result.write_char(alphabet[v >> 4].to_int().unsafe_to_char())
      result.write_char(alphabet[v & 15].to_int().unsafe_to_char())
    }
  }
  result.to_string()
}

///|
fn from_hex_digit(value : Byte) -> Int32? {
  let v = value.to_int()
  if v >= 48 && v <= 57 {
    Some(v - 48)
  } else if v >= 65 && v <= 70 {
    Some(v - 55)
  } else if v >= 97 && v <= 102 {
    Some(v - 87)
  } else {
    None
  }
}

///|
fn form_decode(value : StringView) -> Result[String, String] {
  let input = @utf8.encode(value)
  let out : Array[Byte] = []
  let mut pos = 0
  while pos < input.length() {
    if input[pos] == b'%' {
      if pos + 2 >= input.length() {
        return Err("invalid percent escape")
      }
      guard from_hex_digit(input[pos + 1]) is Some(hi) &&
        from_hex_digit(input[pos + 2]) is Some(lo) else {
        return Err("invalid percent escape")
      }
      out.push((hi * 16 + lo).to_byte())
      pos += 3
    } else {
      out.push(if input[pos] == b'+' { b' ' } else { input[pos] })
      pos += 1
    }
  }
  let bytes = Bytes::from_array(out)
  let text = @utf8.decode(bytes) catch { _ => return Err("invalid UTF-8") }
  Ok(text)
}

///|
/// Create a one-use authorization attempt with OS-generated state and PKCE verifier.
pub fn OAuthAttempt::create(
  client_id : String,
  redirect_uri : String,
  scopes : Array[String],
) -> Result[OAuthAttempt, String] {
  if client_id == "" || redirect_uri == "" || scopes.is_empty() {
    return Err("client ID, redirect URI and scopes are required")
  }
  let state_bytes = @seed.bytes(32, @random.source) catch {
    _ => return Err("secure random generation failed")
  }
  let verifier_bytes = @seed.bytes(64, @random.source) catch {
    _ => return Err("secure random generation failed")
  }
  Ok({
    client_id,
    redirect_uri,
    scopes: scopes.copy(),
    state: @base64.encode(state_bytes[:], kind=Url, padding=false),
    verifier: @base64.encode(verifier_bytes[:], kind=Url, padding=false),
  })
}

///|
pub fn OAuthAttempt::authorization_url(self : OAuthAttempt) -> String {
  let verifier = @utf8.encode(self.verifier)
  let hash = @crypto.sha256(verifier)
  let challenge = @base64.encode(hash[:], kind=Url, padding=false)
  let scope = self.scopes.join(" ")
  "https://accounts.google.com/o/oauth2/auth?client_id=\{form_encode(self.client_id)}&redirect_uri=\{form_encode(self.redirect_uri)}&response_type=code&scope=\{form_encode(scope)}&state=\{form_encode(self.state)}&code_challenge=\{challenge}&code_challenge_method=S256&access_type=offline&prompt=consent"
}

///|
/// Validate callback path, state and uniqueness before exposing the code.
pub fn OAuthAttempt::validate_callback(
  self : OAuthAttempt,
  path : String,
) -> Result[String, String] {
  let segments : Array[String] = []
  for part in path.split("?") {
    segments.push(part.to_owned())
  }
  if segments.length() != 2 || segments[0] != "/callback" {
    return Err("unexpected callback path")
  }
  let mut state : String? = None
  let mut code : String? = None
  let mut error : String? = None
  for parameter in segments[1].split("&") {
    let parts : Array[String] = []
    for part in parameter.split("=") {
      parts.push(part.to_owned())
    }
    if parts.length() != 2 {
      return Err("invalid callback parameter")
    }
    let key = match form_decode(parts[0][:]) {
      Ok(v) => v
      Err(e) => return Err(e)
    }
    let value = match form_decode(parts[1][:]) {
      Ok(v) => v
      Err(e) => return Err(e)
    }
    if key == "state" {
      if state is Some(_) {
        return Err("duplicate OAuth state")
      }
      state = Some(value)
    }
    if key == "code" {
      if code is Some(_) {
        return Err("duplicate authorization code")
      }
      code = Some(value)
    }
    if key == "error" {
      if error is Some(_) {
        return Err("duplicate OAuth error")
      }
      error = Some(value)
    }
  }
  guard state is Some(actual) else { return Err("missing OAuth state") }
  let expected_bytes = @utf8.encode(self.state)
  let actual_bytes = @utf8.encode(actual)
  if expected_bytes.length() != actual_bytes.length() {
    return Err("OAuth state mismatch")
  }
  let mut difference = 0
  for i = 0; i < expected_bytes.length(); i = i + 1 {
    difference = difference |
      (expected_bytes[i].to_int() ^ actual_bytes[i].to_int())
  }
  if difference != 0 {
    return Err("OAuth state mismatch")
  }
  if error is Some(_) {
    return Err("authorization denied")
  }
  guard code is Some(result) && result != "" else {
    return Err("missing authorization code")
  }
  Ok(result)
}

///|
/// Encode the token exchange form. Do not log the returned value.
pub fn OAuthAttempt::exchange_form(
  self : OAuthAttempt,
  code : String,
  client_secret : String,
) -> String {
  let form = "client_id=\{form_encode(self.client_id)}&code=\{form_encode(code)}&code_verifier=\{form_encode(self.verifier)}&grant_type=authorization_code&redirect_uri=\{form_encode(self.redirect_uri)}"
  if client_secret == "" {
    form
  } else {
    form + "&client_secret=\{form_encode(client_secret)}"
  }
}

///|
pub fn oauth_refresh_form(
  client_id : String,
  client_secret : String,
  refresh_token : String,
) -> String {
  "client_id=\{form_encode(client_id)}&client_secret=\{form_encode(client_secret)}&refresh_token=\{form_encode(refresh_token)}&grant_type=refresh_token"
}
