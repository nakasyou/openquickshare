"""Quick Share confirmation PIN reconstructed from the Windows executable."""

def _remainder(value: int, modulus: int) -> int:
    return value % modulus if value >= 0 else -((-value) % modulus)


def confirmation_pin(auth_secret: bytes) -> str:
    if len(auth_secret) != 32:
        raise ValueError('expected a 32-byte authentication secret')
    value=0
    multiplier=1
    for octet in auth_secret:
        signed=octet if octet < 128 else octet-256
        value=_remainder(value+signed*multiplier,9973)
        multiplier=_remainder(multiplier*31,9973)
    return f'{abs(value):04d}'
