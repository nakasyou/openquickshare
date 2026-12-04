///|
/// Detect an existing or interrupted registration without exposing its secrets.
pub async fn has_registered_identity(client : @core.WindowsClient) -> Bool {
  let store = SecretStore::open()
  @async.with_task_group() <| group => {
    group.add_defer(() => @async.protect_from_cancel(() => store.close()))
    let current = store.get("openquickshare.google.private_identity", client.id)
    let pending = store.get(
      "openquickshare.google.private_identity",
      client.id + ":pending",
    )
    current is Some(_) || pending is Some(_)
  }
}
