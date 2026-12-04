///|
async test "cloud file streaming handles segment boundaries and rejects corruption" {
  let dir = @fs.tmpdir(prefix="oqs-cloud-stream-test-")
  let key = Bytes::make(32, b'\x42')
  let source_path = "\{dir}/source"
  let encrypted_path = "\{dir}/encrypted"
  let decrypted_path = "\{dir}/decrypted"
  for size in [1, 1048519, 1048520, 1048521, 2097080, 2097081] {
    let original = Bytes::make(size, b'\x67')
    @fs.write_file(source_path, original, create_mode=CreateNew)
    let source = @fs.open(source_path, mode=ReadOnly)
    let output = @fs.create(encrypted_path, allow_existing=false)
    let encrypted_size = encrypt_file(
      source,
      size.to_uint64(),
      key,
      "file-id",
      output,
    )
    source.close()
    output.close()
    let encrypted = @fs.read_file(encrypted_path).binary()
    assert_eq(encrypted_size, encrypted.length().to_uint64())
    assert_eq(encrypted_size, expected_ciphertext_size(size.to_uint64()))
    let item : @core.CloudDownload = {
      id: "file-id",
      name: "test",
      url: "",
      size: size.to_uint64(),
    }
    decrypt_file(encrypted_path, decrypted_path, key, item)
    assert_eq(@fs.read_file(decrypted_path).binary(), original)
    @fs.remove(decrypted_path)
    if size == 1048521 {
      let corrupt : Array[Byte] = []
      for i = 0; i < encrypted.length(); i = i + 1 {
        corrupt.push(
          if i == encrypted.length() - 1 {
            encrypted[i] ^ b'\x01'
          } else {
            encrypted[i]
          },
        )
      }
      @fs.remove(encrypted_path)
      @fs.write_file(
        encrypted_path,
        Bytes::from_array(corrupt),
        create_mode=CreateNew,
      )
      let rejected = try {
        decrypt_file(encrypted_path, decrypted_path, key, item)
        false
      } catch {
        _ => true
      }
      assert_true(rejected)
      @fs.remove(decrypted_path)
      @fs.remove(encrypted_path)
      @fs.write_file(
        encrypted_path,
        encrypted[:encrypted.length() - 1].to_owned(),
        create_mode=CreateNew,
      )
      let truncated = try {
        decrypt_file(encrypted_path, decrypted_path, key, item)
        false
      } catch {
        _ => true
      }
      assert_true(truncated)
      assert_true(!@fs.exists(decrypted_path))
    }
    @fs.remove(source_path)
    @fs.remove(encrypted_path)
  }
  @fs.rmdir(dir)
}
