///|
test "generated identities preserve account and have publishable keys" {
  let cert = @core.parse_public_certificate(
    b"\x0a\x20\x63\x0d\xcd\x29\x66\xc4\x33\x66\x91\x12\x54\x48\xbb\xb2\x5b\x4f\xf4\x12\xa4\x9c\x73\x2d\xb2\xc8\xab\xc1\xb8\x58\x1b\xd7\x10\xdd\x12\x20\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f\x10\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1a\x1b\x1c\x1d\x1e\x1f\x1a\x5b\x30\x59\x30\x13\x06\x07\x2a\x86\x48\xce\x3d\x02\x01\x06\x08\x2a\x86\x48\xce\x3d\x03\x01\x07\x03\x42\x00\x04\x6b\x17\xd1\xf2\xe1\x2c\x42\x47\xf8\xbc\xe6\xe5\x63\xa4\x40\xf2\x77\x03\x7d\x81\x2d\xeb\x33\xa0\xf4\xa1\x39\x45\xd8\x98\xc2\x96\x4f\xe3\x42\xe2\xfe\x1a\x7f\x9b\x8e\xe7\xeb\x4a\x7c\x0f\x9e\x16\x2b\xce\x33\x57\x6b\x31\x5e\xce\xcb\xb6\x40\x68\x37\xbf\x51\xf5\x22\x02\x08\x64\x2a\x06\x08\xff\xc7\xaf\xa0\x25\x3a\x0e\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x42\x24\x9c\xec\xfe\x59\x0b\x78\x52\x78\x7d\xef\xd0\x16\x04\xea\x76\xc1\x3a\x5f\x10\x78\xc1\x93\xec\xc9\xa1\x98\x5a\x1c\x34\xb0\x8a\xfd\xe9\x57\x30\xaf\x4a\x20\xfd\x0f\xe7\x14\x21\x11\x3e\xa8\xb9\xa8\x87\xcc\xc3\x5c\x72\x1b\xc2\x5d\x78\x48\x11\x09\xe2\x5a\x1d\x58\x85\x7f\x4c\x01\xda\xc9\x50\x01",
  ).unwrap()
  let trust : TrustContext = { identities: [], certificates: [cert], }
  let generated = generate_pending_identity(trust, None, 1000UL)
  let (request, fresh) = identity_publish_request(generated, 1000UL)
  assert_true(fresh)
  assert_true(request.length() > 0)
  let parsed = @json.parse(generated, preserve_number_repr=true)
  let identities = parse_identity_entries(parsed, 1000UL)
  assert_eq(identities.length(), 1)
  assert_eq(
    @core.certificate_account(identities[0].certificate()).unwrap(),
    b"owner@example.test",
  )
  let redacted = { ..cert, metadata_key: b"", }
  let searchable : TrustContext = { identities, certificates: [redacted], }
  let advertised = b"\x22" +
    @core.certificate_advertisement(cert, b"\x12\x34").unwrap()
  assert_true(searchable.advertised_same_account(advertised, 1000UL))
  assert_true(searchable.advertised_identity(advertised, 1000UL) is Some(_))
  assert_true(searchable.advertised_identity(advertised, 9999999999UL) is None)
  assert_false(
    searchable.advertised_same_account(
      b"\x22" + Bytes::make(16, b'\x00'),
      1000UL,
    ),
  )
  assert_false(searchable.advertised_same_account(advertised, 9999999999UL))
  assert_false(trust.advertised_same_account(advertised, 1000UL))
  let second_advertised = b"\x22" +
    @core.certificate_advertisement(cert, b"\xab\xcd").unwrap()
  assert_true(
    searchable.same_advertised_device(advertised, second_advertised, 1000UL),
  )
  assert_false(
    searchable.same_advertised_device(
      advertised,
      b"\x22" + Bytes::make(16, b'\x00'),
      1000UL,
    ),
  )
  assert_false(
    searchable.same_advertised_device(
      advertised, second_advertised, 9999999999UL,
    ),
  )
  let other = @core.generate_identity_credential(
    cert,
    b"Other device",
    Bytes::make(31, b'\x00') + b"\x02",
    Bytes::make(32, b'\x07'),
    Bytes::make(14, b'\x08'),
    200UL,
    5000UL,
  ).unwrap()
  let other_cert = @core.parse_public_certificate(other.certificate).unwrap()
  let both : TrustContext = { identities, certificates: [cert, other_cert], }
  let other_advertised = b"\x22" +
    @core.certificate_advertisement(other_cert, b"\xab\xcd").unwrap()
  assert_true(both.advertised_same_account(other_advertised, 1000UL))
  let sender = @core.PrivateIdentity::from_pkcs8(other_cert, other.private_key).unwrap()
  let auth = Bytes::make(32, b'\x11')
  let signature = sender.sign(auth, 1).unwrap()
  let proof = @core.certificate_secret_proof(identities[0].certificate(), auth).unwrap()
  let redacted_peer : TrustContext = {
    identities,
    certificates: [{ ..other_cert, metadata_key: b"", }],
  }
  assert_true(redacted_peer.verify_known_signature(auth, 1, signature, 1000UL))
  assert_true(
    redacted_peer.verify_self(
      auth,
      1,
      proof,
      signature,
      1000UL,
      endpoint_info=other_advertised,
    ),
  )
  assert_false(
    redacted_peer.verify_self(
      auth,
      1,
      proof,
      signature,
      1000UL,
      endpoint_info=advertised,
    ),
  )
  assert_false(redacted_peer.verify_self(auth, 1, proof, signature, 1000UL))

  assert_false(
    both.same_advertised_device(advertised, other_advertised, 1000UL),
  )
  let registered = identities[0].certificate()
  let renewal_trust : TrustContext = {
    identities,
    certificates: [{ ..registered, metadata_key: b"", }],
  }
  let renewed = generate_pending_identity(
    renewal_trust,
    Some(generated),
    1100UL,
  )
  let renewed_json = @json.parse(renewed, preserve_number_repr=true)
  assert_eq(parse_identity_entries(renewed_json, 1100UL).length(), 2)
  let (_, renewed_fresh) = identity_publish_request(renewed, 1100UL)
  assert_true(renewed_fresh)
  let later = 1000UL + 8UL * 86400UL
  assert_true(pending_publish_request(generated, later) is None)
  let recovered = generate_pending_identity(trust, Some(generated), later)
  let (_, recovered_fresh) = identity_publish_request(recovered, later)
  assert_true(recovered_fresh)
  let recovered_json = @json.parse(recovered, preserve_number_repr=true)
  guard parsed is { "device_id": String(before), .. } &&
    recovered_json is { "device_id": String(after), .. } else {
    fail("missing device ID")
  }
  assert_eq(before, after)
  assert_eq(parse_identity_entries(recovered_json, later).length(), 1)
  let malformed_rejected = try {
    ignore(pending_publish_request("not JSON", later))
    false
  } catch {
    _ => true
  }
  assert_true(malformed_rejected)
}
