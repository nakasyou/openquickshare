///|
/// Save a newly issued refresh token, or retain an existing one on reauthorization,
/// then synchronize shared certificates using the new access token.
pub async fn finish_authorization(
  client : @core.WindowsClient,
  tokens : Tokens,
) -> Int32 {
  let store = SecretStore::open()
  @async.with_task_group() <| group => {
    group.add_defer(() => @async.protect_from_cancel(() => store.close()))
    match tokens.refresh_token {
      Some(token) => store.put("openquickshare.google.oauth", client.id, token)
      None =>
        if store.get("openquickshare.google.oauth", client.id) is None {
          raise GoogleError(
            "Google did not return a refresh token and none is stored",
          )
        }
    }
  }
  sync_certificates(client, tokens.access_token)
}
