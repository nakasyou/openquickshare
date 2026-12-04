///|
async fn main {
  let store = @google.SecretStore::open()
  let service = "openquickshare.test.moonbit.temporary"
  let user = "temporary-test-only"
  ignore(store.delete(service, user))
  store.put(service, user, "test-value-not-a-credential")
  if store.get(service, user) != Some("test-value-not-a-credential") {
    fail("keyring mismatch")
  }
  if !store.delete(service, user) || store.get(service, user) is Some(_) {
    fail("keyring cleanup failed")
  }
  store.close()
  println("Secret Service create, read and delete succeeded.")
}
