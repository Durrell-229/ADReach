from adreach.security_descriptor import parse_security_descriptor, sid_to_str


def _sid(*subs: int) -> bytes:
    body = bytes([1, len(subs)]) + (5).to_bytes(6, "big") + b"".join(s.to_bytes(4, "little") for s in subs)
    return body


def _ace(ace_type: int, flags: int, mask: int, sid: bytes) -> bytes:
    body = mask.to_bytes(4, "little") + sid
    size = 4 + len(body)
    return bytes([ace_type, flags]) + size.to_bytes(2, "little") + body


def _sd(aces: list[bytes]) -> bytes:
    acl_body = b"".join(aces)
    acl = bytes([2, 0]) + (8 + len(acl_body)).to_bytes(2, "little") + len(aces).to_bytes(4, "little") + acl_body
    header = bytes([1, 0]) + (0x8000).to_bytes(2, "little")
    header += (0).to_bytes(4, "little") + (0).to_bytes(4, "little")
    header += (0).to_bytes(4, "little") + (20).to_bytes(4, "little")
    return header + acl


def test_sid_to_str():
    assert sid_to_str(_sid(21, 1000, 513)) == "S-1-5-21-1000-513"


def test_parse_generic_all_ace():
    sid = _sid(21, 1000, 1105)
    raw = _sd([_ace(0, 0, 0x10000000, sid)])
    aces = parse_security_descriptor(raw)
    assert len(aces) == 1
    assert aces[0]["trustee"] == "S-1-5-21-1000-1105"
    assert "GENERIC_ALL" in aces[0]["right"]
    assert aces[0]["ace_type"] == "allow"


def test_parse_force_change_password_extended_right():
    # Object ACE (type 5) with ACE_OBJECT_TYPE_PRESENT and FORCE_CHANGE_PASSWORD GUID.
    sid = _sid(21, 1000, 1106)
    guid = bytes.fromhex("297029700d11d0a76800aa006e0529")  # placeholder shape replaced below
    # Build the GUID bytes in little-endian form for 00299570-246d-11d0-a768-00aa006e0529.
    guid_le = (
        (0x00299570).to_bytes(4, "little")
        + (0x246D).to_bytes(2, "little")
        + (0x11D0).to_bytes(2, "little")
        + bytes.fromhex("a76800aa006e0529")
    )
    body = (0x00000100).to_bytes(4, "little") + sid + guid_le
    ace = bytes([5, 1]) + (4 + len(body)).to_bytes(2, "little") + body
    aces = parse_security_descriptor(_sd([ace]))
    assert len(aces) == 1
    assert aces[0]["trustee"] == "S-1-5-21-1000-1106"
    assert "FORCE_CHANGE_PASSWORD" in aces[0]["right"]
    assert aces[0]["object_type"] == "00299570-246d-11d0-a768-00aa006e0529"


def test_rejects_bad_revision():
    raw = bytearray(_sd([]))
    raw[0] = 9
    try:
        parse_security_descriptor(bytes(raw))
    except ValueError as exc:
        assert "revision" in str(exc)
    else:
        raise AssertionError("expected ValueError")
