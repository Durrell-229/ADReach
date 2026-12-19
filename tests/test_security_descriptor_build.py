from adreach.security_descriptor import (
    build_ace,
    build_owner_descriptor,
    build_security_descriptor,
    mask_for_rights,
    parse_security_descriptor,
    parse_security_descriptor_owner,
    str_to_sid,
    with_added_ace,
)


def test_str_to_sid_roundtrip():
    raw = str_to_sid("S-1-5-21-1000-1001-2000")
    assert raw[0] == 1 and raw[1] == 4
    from adreach.security_descriptor import sid_to_str

    assert sid_to_str(raw) == "S-1-5-21-1000-1001-2000"


def test_mask_for_rights():
    assert mask_for_rights("GENERIC_ALL") == 0x10000000
    assert mask_for_rights("WRITE_DACL") == 0x00040000
    assert mask_for_rights("WRITE_OWNER") == 0x00080000
    assert mask_for_rights("FORCE_CHANGE_PASSWORD") == (0x100 | 0x20)


def test_with_added_ace_preserves_existing_and_appends():
    original = build_security_descriptor(
        dacl_aces=[build_ace("S-1-5-21-1000-512", 0x10000000)],
        owner_sid="S-1-5-18",
    )
    updated = with_added_ace(original, "S-1-5-21-1000-1001-1000", 0x00040000)
    aces = parse_security_descriptor(updated)
    assert len(aces) == 2
    assert aces[1]["trustee"] == "S-1-5-21-1000-1001-1000"
    assert "WRITE_DACL" in aces[1]["right"]
    assert parse_security_descriptor_owner(updated) == "S-1-5-18"


def test_build_owner_descriptor_sets_owner_and_keeps_dacl():
    original = build_security_descriptor(
        dacl_aces=[build_ace("S-1-5-21-1000-1001-2000", 0x10000000)],
        owner_sid="S-1-5-21-1000-1001-3001",
    )
    updated = build_owner_descriptor("S-1-5-21-1000-1001-3000", original)
    assert parse_security_descriptor_owner(updated) == "S-1-5-21-1000-1001-3000"
    assert parse_security_descriptor(updated)[0]["trustee"] == "S-1-5-21-1000-1001-2000"
