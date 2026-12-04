///|
pub suberror GoogleError {
  GoogleError(String)
}

///|
pub(all) struct Tokens {
  access_token : String
  refresh_token : String?
}

///|
/// Parse and validate a Google OAuth token response without logging credentials.
pub fn parse_token_response(data : String) -> Result[Tokens, String] {
  let response = @json.parse(data) catch {
    _ => return Err("invalid token response JSON")
  }
  guard response is { "access_token": String(access_token), .. } &&
    access_token != "" else {
    return Err("missing access token")
  }
  let refresh_token = match response {
    { "refresh_token": String(token), .. } if token != "" => Some(token)
    _ => None
  }
  Ok({ access_token, refresh_token, })
}

///|
async fn token_request(form : String) -> Tokens {
  let (response, body) = @async.with_timeout(20000, () => {
    @http.post("https://oauth2.googleapis.com/token", form, headers={
      "Content-Type": "application/x-www-form-urlencoded",
      "Accept": "application/json",
    })
  })
  if response.code != 200 {
    raise GoogleError("OAuth token endpoint returned HTTP \{response.code}")
  }
  let text = body.text()
  if text.length() > 65536 {
    raise GoogleError("OAuth token response too large")
  }
  match parse_token_response(text) {
    Ok(v) => v
    Err(e) => raise GoogleError(e)
  }
}

///|
/// Refresh an access token using the Windows client's OAuth credentials.
pub async fn refresh(
  client : @core.WindowsClient,
  refresh_token : String,
) -> Tokens {
  if refresh_token == "" {
    raise GoogleError("refresh token is required")
  }
  token_request(
    @core.oauth_refresh_form(client.id, client.secret, refresh_token),
  )
}

///|
/// Run the interactive loopback OAuth flow. Tokens are returned only in memory.
pub async fn authorize(client : @core.WindowsClient) -> Tokens {
  let server = @http.Server(@socket.Addr::parse("127.0.0.1:0"))
  defer server.close()
  let redirect = "http://127.0.0.1:\{server.addr.port()}/callback"
  let attempt = match
    @core.OAuthAttempt::create(client.id, redirect, [
      "https://www.googleapis.com/auth/nearbysharing-pa",
    ]) {
    Ok(v) => v
    Err(e) => raise GoogleError(e)
  }
  let url = attempt.authorization_url()
  println("Open the Google authorization URL in your browser:\n\{url}")
  @async.with_task_group() <| group => {
    group.spawn_bg(no_wait=true, () => ignore(@process.run("xdg-open", [url])))
    let code = @async.with_timeout(600000, () => {
      for ;; {
        let (conn, _) = server.accept()
        let result = try {
          let request = @async.with_timeout(10000, () => conn.read_request())
          let result = if request.meth == Get {
            attempt.validate_callback(request.path)
          } else {
            Err("unexpected HTTP method")
          }
          let status = if result is Ok(_) { 200 } else { 400 }
          conn.send_response(
            status,
            if status == 200 {
              "OK"
            } else {
              "Bad Request"
            },
            extra_headers={
              "Content-Type": "text/plain; charset=utf-8",
              "Cache-Control": "no-store",
            },
          )
          conn.write_string(
            if status == 200 {
              "Authorization received. You can close this window."
            } else {
              "Invalid authorization callback."
            },
          )
          conn.end_response()
          result
        } catch {
          err if @async.is_cancellation_error(err) => {
            conn.close()
            raise err
          }
          _ => Err("invalid callback")
        }
        conn.close()
        match result {
          Ok(value) => return value
          Err("authorization denied") =>
            raise GoogleError("authorization denied")
          Err(_) => ()
        }
      }
      abort("unreachable")
    })
    token_request(attempt.exchange_form(code, client.secret))
  }
}

///|
/// Read the unique client embedded in the existing Windows executable.
pub async fn windows_client(path : String) -> @core.WindowsClient {
  let contents = @fs.read_file(path).binary()
  match @core.windows_oauth_client(contents) {
    Ok(v) => v
    Err(e) => raise GoogleError(e)
  }
}

///|
/// Use an explicitly configured OAuth client, otherwise read the Windows client.
/// Secrets are read from the environment and never printed or passed as arguments.
pub async fn configured_client(path : String) -> @core.WindowsClient {
  match @env.get_env_var("OQS_CLIENT_ID") {
    None => windows_client(path)
    Some(id) => {
      if id == "" {
        raise GoogleError("OQS_CLIENT_ID must not be empty")
      }
      { id, secret: @env.get_env_var("OQS_CLIENT_SECRET").unwrap_or(""), }
    }
  }
}
