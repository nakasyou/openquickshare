///|
async fn main {
  let args = @argparse.Command("identity-vector", positionals=[
    PositionArg("template", num_args=@argparse.ValueRange::single()),
    PositionArg("cert_out", num_args=@argparse.ValueRange::single()),
    PositionArg("key_out", num_args=@argparse.ValueRange::single()),
  ]).parse()
  guard args.values
    is {
      "template": [template_path],
      "cert_out": [cert_path],
      "key_out": [key_path],
      ..
    } else {
    fail("paths required")
  }
  let template = match
    @core.parse_public_certificate(@fs.read_file(template_path).binary()) {
    Ok(v) => v
    Err(e) => fail(e)
  }
  let scalar = Bytes::make(31, b'\x00') + b"\x02"
  let generated = match
    @core.generate_identity_credential(
      template,
      b"Test PC",
      scalar,
      Bytes::make(32, b'\x07'),
      Bytes::make(14, b'\x08'),
      100UL,
      10000UL,
    ) {
    Ok(v) => v
    Err(e) => fail(e)
  }
  @fs.write_file(
    cert_path,
    generated.certificate,
    create_mode=CreateNew,
    permission=0o600,
  )
  @fs.write_file(
    key_path,
    generated.private_key,
    create_mode=CreateNew,
    permission=0o600,
  )
}
