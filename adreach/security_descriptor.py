"""Binary Windows security-descriptor parsing for Active Directory ACLs.

Parses ``nTSecurityDescriptor`` bytes into normalized ACE dictionaries with
SID strings, access masks and object-type GUIDs. Keeps ADReach free of
third-party ACL dependencies while remaining compatible with ldap3's cached
``SecurityDescriptor`` objects when available.
"""
from __future__ import annotations

from typing import Any


# Access mask bits (MS-DTYP 2.4.3).
ACCESS_MASK_FLAGS: list[tuple[int, str]] = [
    (0x00000001, "CREATE_CHILD"),
    (0x00000002, "DELETE_CHILD"),
    (0x00000004, "LIST_CHILDREN"),
    (0x00000008, "WRITE_SELF"),
    (0x00000010, "READ_PROPERTY"),
    (0x00000020, "WRITE_PROPERTY"),
    (0x00000040, "DELETE_TREE"),
    (0x00000080, "LIST_OBJECT"),
    (0x00000100, "CONTROL_ACCESS"),
    (0x00010000, "DELETE"),
    (0x00020000, "READ_CONTROL"),
    (0x00040000, "WRITE_DACL"),
    (0x00080000, "WRITE_OWNER"),
    (0x00100000, "SYNCHRONIZE"),
    (0x01000000, "ACCESS_SYSTEM_SECURITY"),
    (0x02000000, "MAXIMUM_ALLOWED"),
    (0x10000000, "GENERIC_ALL"),
    (0x20000000, "GENERIC_EXECUTE"),
    (0x40000000, "GENERIC_WRITE"),
    (0x80000000, "GENERIC_READ"),
]

# Extended right GUIDs used by the v0.4 modules.
DS_REPLICATION_GET_CHANGES = "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2"
DS_REPLICATION_GET_CHANGES_ALL = "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2"
DS_REPLICATION_GET_CHANGES_FILTERED_SET = "89e95b76-444d-4c62-991a-0facbeda640c"
CERTIFICATE_ENROLLMENT = "0e10c968-78fb-11d2-90d4-00c04f79dc55"
CERTIFICATE_AUTO_ENROLLMENT = "a05b8cc2-17bc-4802-a710-e7c15ab866a2"

# Extended right GUID -> human label.
EXTENDED_RIGHTS: dict[str, str] = {
    "00299570-246d-11d0-a768-00aa006e0529": "FORCE_CHANGE_PASSWORD",
    "ab721a53-1e2f-11d0-9819-00aa0040529b": "USER_FORCE_PASSWORD",
    "bf9679c0-0de6-11d0-a285-00aa003049e2": "SELF_MEMBERSHIP",
    "f3a64788-5306-11d1-a9c5-0000f80367c1": "VALIDATED_WRITE",
    DS_REPLICATION_GET_CHANGES: "DS_REPLICATION_GET_CHANGES",
    DS_REPLICATION_GET_CHANGES_ALL: "DS_REPLICATION_GET_CHANGES_ALL",
    DS_REPLICATION_GET_CHANGES_FILTERED_SET: "DS_REPLICATION_GET_CHANGES_FILTERED_SET",
    CERTIFICATE_ENROLLMENT: "CERTIFICATE_ENROLLMENT",
    CERTIFICATE_AUTO_ENROLLMENT: "CERTIFICATE_AUTO_ENROLLMENT",
    "00000000-0000-0000-0000-000000000000": "",
}

# Right GUIDs on attribute objects (common AD attributes).
ATTRIBUTE_RIGHTS: dict[str, str] = {
    "bf9679c0-0de6-11d0-a285-00aa003049e2": "MEMBER",
    "bf9679c1-0de6-11d0-a285-00aa003049e2": "MEMBER_OF",
    "bf967a68-0de6-11d0-a285-00aa003049e2": "OBJECT_SID",
    "3f78c3e5-f79a-46bd-a0b8-9d18116ddc79": "ALLOWED_TO_ACT",
    "72e39547-7b18-11d1-adef-00c04fd8d5cd": "SERVICE_PRINCIPAL_NAME",
}


# Core AD object-type GUIDs.
OBJECT_CLASS_GUIDS: dict[str, str] = {
    "bf967aba-0de6-11d0-a285-00aa003049e2": "USER",
    "bf967a9c-0de6-11d0-a285-00aa003049e2": "GROUP",
    "bf967a86-0de6-11d0-a285-00aa003049e2": "COMPUTER",
    "bf967aa5-0de6-11d0-a285-00aa003049e2": "ORGANIZATIONAL_UNIT",
    "f30e3bbf-9ff0-11d1-b603-0000f80367c1": "GPO",
    "4828cc14-1437-45bc-9b07-ad6f015e5f28": "INET_ORG_PERSON",
    "f30e3bbe-9ff0-11d1-b603-0000f80367c1": "DOMAIN",
}


def sid_to_str(data: bytes) -> str:
    """Convert a binary SID (SID structure) to S-1-... notation."""
    if not data or len(data) < 8:
        return ""
    revision = data[0]
    subauth_count = data[1]
    authority = int.from_bytes(data[2:8], "big")
    subs = []
    for i in range(subauth_count):
        start = 8 + i * 4
        if start + 4 > len(data):
            break
        subs.append(str(int.from_bytes(data[start:start + 4], "little")))
    return "S-%d-%d%s" % (revision, authority, ("-" + "-".join(subs)) if subs else "")


def _guid(raw: bytes) -> str:
    if len(raw) != 16:
        return ""
    b = raw
    # Windows GUIDs are displayed in mixed-endian form.
    d1 = int.from_bytes(b[0:4], "little")
    d2 = int.from_bytes(b[4:6], "little")
    d3 = int.from_bytes(b[6:8], "little")
    d4 = b[8:10].hex()
    d5 = b[10:16].hex()
    return f"{d1:08x}-{d2:04x}-{d3:04x}-{d4}-{d5}"


def _mask_to_rights(mask: int, object_type: str = "", inherited_type: str = "") -> list[str]:
    rights: list[str] = []
    generic = mask & (0x10000000 | 0x40000000 | 0x80000000 | 0x20000000)
    if mask & 0x10000000:
        rights.append("GENERIC_ALL")
    if mask & 0x40000000:
        rights.append("GENERIC_WRITE")
    if mask & 0x80000000:
        rights.append("GENERIC_READ")
    if mask & 0x20000000:
        rights.append("GENERIC_EXECUTE")
    for bit, name in ACCESS_MASK_FLAGS:
        if generic and name.startswith("GENERIC_"):
            continue
        if mask & bit:
            rights.append(name)
    if not rights and mask:
        rights.append(f"MASK_0x{mask:08x}")
    ot = (object_type or "").lower()
    if ot:
        label = EXTENDED_RIGHTS.get(ot) or ATTRIBUTE_RIGHTS.get(ot) or ""
        if label and (mask & 0x00000100 or "CONTROL_ACCESS" in rights):
            rights.insert(0, label)
        elif label:
            rights.insert(0, label)
        if (inherited_type or "").lower() in OBJECT_CLASS_GUIDS:
            rights.append("APPLIES_TO_" + OBJECT_CLASS_GUIDS[(inherited_type or "").lower()])
    return rights


def parse_security_descriptor_owner(raw: bytes) -> str:
    """Return the owner SID of a self-relative security descriptor."""
    if not raw or len(raw) < 20 or raw[0] != 1:
        return ""
    offset_owner = int.from_bytes(raw[4:8], "little")
    if not offset_owner or offset_owner >= len(raw):
        return ""
    size = _sid_length(raw[offset_owner:])
    if not size:
        return ""
    return sid_to_str(raw[offset_owner:offset_owner + size])


def parse_security_descriptor(raw: bytes) -> list[dict[str, Any]]:
    """Parse a binary self-relative security descriptor into ACE dictionaries.

    Returns entries of the form::

        {"trustee": "S-1-5-21-...", "right": "GENERIC_ALL WRITE_PROPERTY",
         "ace_type": "allow", "object_type": "...", "inherited": False}

    Raises ``ValueError`` on malformed input.
    """
    if raw is None:
        return []
    if isinstance(raw, str):
        raw = raw.encode("latin1", "ignore")
    if len(raw) < 20:
        return []
    revision = raw[0]
    if revision != 1:
        raise ValueError(f"unsupported security descriptor revision: {revision}")
    control = int.from_bytes(raw[2:4], "little")
    offset_owner = int.from_bytes(raw[4:8], "little")
    offset_group = int.from_bytes(raw[8:12], "little")
    offset_sacl = int.from_bytes(raw[12:16], "little")
    offset_dacl = int.from_bytes(raw[16:20], "little")
    # Prefer DACL; fall back to SACL if no DACL is present.
    acl_offset = offset_dacl or offset_sacl
    if not acl_offset or acl_offset + 8 > len(raw):
        return []
    acl_rev = raw[acl_offset]
    if acl_rev not in (2, 4):
        raise ValueError(f"unsupported ACL revision: {acl_rev}")
    ace_count = int.from_bytes(raw[acl_offset + 4:acl_offset + 8], "little")
    pos = acl_offset + 8
    out: list[dict[str, Any]] = []
    for _ in range(ace_count):
        if pos + 4 > len(raw):
            break
        ace_type = raw[pos]
        ace_flags = raw[pos + 1]
        ace_size = int.from_bytes(raw[pos + 2:pos + 4], "little")
        if ace_size < 8 or pos + ace_size > len(raw):
            break
        body = raw[pos + 4:pos + ace_size]
        mask = int.from_bytes(body[0:4], "little")
        object_type = ""
        inherited_type = ""
        if ace_type in (5, 6, 7, 8, 13, 14, 15, 16):
            # ACCESS_*_OBJECT_ACE: Mask (4), Flags (4), optional ObjectType and
            # InheritedObjectType GUIDs, then the trustee SID (MS-DTYP 2.4.4).
            if len(body) < 8:
                pos += ace_size
                continue
            object_flags = int.from_bytes(body[4:8], "little")
            idx = 8
            if object_flags & 0x00000001 and len(body) >= idx + 16:
                object_type = _guid(body[idx:idx + 16])
                idx += 16
            if object_flags & 0x00000002 and len(body) >= idx + 16:
                inherited_type = _guid(body[idx:idx + 16])
                idx += 16
            sid_len = _sid_length(body[idx:])
            sid = sid_to_str(body[idx:idx + sid_len]) if sid_len else ""
        else:
            sid_len = _sid_length(body[4:])
            sid = sid_to_str(body[4:4 + sid_len])
        if not sid:
            pos += ace_size
            continue
        rights = _mask_to_rights(mask, object_type, inherited_type)
        out.append(
            {
                "trustee": sid,
                "right": " ".join(rights),
                "mask": mask,
                "ace_type": "deny" if ace_type in (0x01, 0x06, 0x0A, 0x0E) else "allow",
                "object_type": object_type,
                "inherited_object_type": inherited_type,
                "inherited": bool(ace_flags & 0x0010),
            }
        )
        pos += ace_size
    return out


def _sid_length(data: bytes) -> int:
    if len(data) < 8:
        return 0
    count = data[1]
    return 8 + 4 * count


# --- encoding helpers for authorized WriteDACL / WriteOwner actions --------

def str_to_sid(sid_str: str) -> bytes:
    """Encode ``S-1-5-21-...`` into a binary SID structure."""
    if not sid_str or not sid_str.upper().startswith("S-"):
        raise ValueError(f"invalid SID: {sid_str!r}")
    numbers = [int(x) for x in sid_str[2:].split("-")]
    if len(numbers) < 2:
        raise ValueError(f"invalid SID: {sid_str!r}")
    revision = numbers[0]
    authority = numbers[1]
    subauthorities = numbers[2:]
    if not 0 <= revision <= 255 or not 0 <= authority <= 2 ** 48 - 1:
        raise ValueError(f"invalid SID: {sid_str!r}")
    if len(subauthorities) > 15:
        raise ValueError(f"invalid SID: {sid_str!r}")
    for sub in subauthorities:
        if not 0 <= sub <= 2 ** 32 - 1:
            raise ValueError(f"invalid SID: {sid_str!r}")
    return bytes([revision, len(subauthorities)]) + authority.to_bytes(6, "big") + b"".join(
        s.to_bytes(4, "little") for s in subauthorities
    )


def _encode_sid(sid_str: str) -> bytes:
    return str_to_sid(sid_str)


def _encode_guid(guid: str) -> bytes:
    """Encode ``xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx`` into mixed-endian GUID bytes."""
    parts = guid.strip().split("-")
    if len(parts) != 5:
        raise ValueError(f"invalid GUID: {guid!r}")
    d1 = int(parts[0], 16).to_bytes(4, "little")
    d2 = int(parts[1], 16).to_bytes(2, "little")
    d3 = int(parts[2], 16).to_bytes(2, "little")
    d4 = bytes.fromhex(parts[3])
    d5 = bytes.fromhex(parts[4])
    if len(d4) != 2 or len(d5) != 6:
        raise ValueError(f"invalid GUID: {guid!r}")
    return d1 + d2 + d3 + d4 + d5


# Access mask by normalized right label (used to build ACEs).
RIGHT_MASKS: dict[str, int] = {
    "ALL": 0x10000000,
    "GENERIC_ALL": 0x10000000,
    "GENERIC_WRITE": 0x40000000,
    "GENERIC_READ": 0x80000000,
    "GENERIC_EXECUTE": 0x20000000,
    "WRITE_DACL": 0x00040000,
    "WRITE_OWNER": 0x00080000,
    "WRITE_PROPERTY": 0x00000020,
    "READ_PROPERTY": 0x00000010,
    "CONTROL_ACCESS": 0x00000100,
    "DELETE": 0x00010000,
    "READ_CONTROL": 0x00020000,
    "CREATE_CHILD": 0x00000001,
    "DELETE_CHILD": 0x00000002,
    "LIST_CHILDREN": 0x00000004,
}

EXTENDED_RIGHT_GUIDS: dict[str, str] = {
    "FORCE_CHANGE_PASSWORD": "00299570-246d-11d0-a768-00aa006e0529",
    "USER_FORCE_PASSWORD": "ab721a53-1e2f-11d0-9819-00aa0040529b",
}


def mask_for_rights(right: str) -> int:
    """Convert a right label (e.g. ``GENERIC_ALL``) to an access mask."""
    normalized = right.upper().replace("-", "_").strip()
    if normalized in RIGHT_MASKS:
        return RIGHT_MASKS[normalized]
    total = 0
    for token in normalized.replace(",", " ").split():
        if token in RIGHT_MASKS:
            total |= RIGHT_MASKS[token]
        elif token in EXTENDED_RIGHT_GUIDS:
            total |= 0x00000100 | 0x00000020
        else:
            raise ValueError(f"unknown right: {right!r}")
    if not total:
        raise ValueError(f"empty right: {right!r}")
    return total


def build_ace(trustee_sid: str, mask: int, *, ace_type: int = 0,
              object_type: str = "", flags: int = 0) -> bytes:
    """Build a single ACE (ACCESS_ALLOWED_ACE or object ACE)."""
    sid_bytes = _encode_sid(trustee_sid)
    if object_type:
        # ACCESS_ALLOWED_OBJECT_ACE: Mask, Flags (ObjectType present), GUID, SID.
        guid = _encode_guid(object_type)
        body = mask.to_bytes(4, "little") + (0x00000001).to_bytes(4, "little") + guid + sid_bytes
        ace_header = bytes([5, flags])
    else:
        body = mask.to_bytes(4, "little") + sid_bytes
        ace_header = bytes([ace_type, flags])
    size = 4 + len(body)
    return ace_header + size.to_bytes(2, "little") + body


def build_security_descriptor(
    *,
    dacl_aces: list[bytes] | None = None,
    owner_sid: str = "",
    group_sid: str = "",
    control: int = 0x8004,
) -> bytes:
    """Build a self-relative security descriptor with optional DACL/owner.

    ``control`` defaults to ``SE_SELF_RELATIVE | SE_DACL_PRESENT`` (0x8004).
    Pass ``control=0x8002`` when only an owner is being set (no DACL).
    """
    dacl, owner, group = b"", b"", b""
    if dacl_aces is not None:
        ace_bytes = b"".join(dacl_aces)
        dacl = bytes([2, 0]) + (8 + len(ace_bytes)).to_bytes(2, "little") + len(dacl_aces).to_bytes(4, "little") + ace_bytes
    if owner_sid:
        owner = _encode_sid(owner_sid)
    if group_sid:
        group = _encode_sid(group_sid)

    # Layout: header (20 bytes), then optional SACL (none), DACL, group, owner.
    offset = 20
    offsets: dict[str, int] = {}
    for name, blob in (("Dacl", dacl), ("GroupSid", group), ("OwnerSid", owner)):
        if blob:
            offsets[name] = offset
            offset += len(blob)
    header = (
        bytes([1, 0])
        + control.to_bytes(2, "little")
        + offsets.get("OwnerSid", 0).to_bytes(4, "little")
        + offsets.get("GroupSid", 0).to_bytes(4, "little")
        + (0).to_bytes(4, "little")  # OffsetSacl
        + offsets.get("Dacl", 0).to_bytes(4, "little")
    )
    return header + dacl + group + owner


def with_added_ace(
    original: bytes,
    trustee_sid: str,
    mask: int,
    *,
    object_type: str = "",
    keep_owner: bool = True,
) -> bytes:
    """Return a rebuilt self-relative security descriptor with an added allow ACE.

    The original DACL's existing ACEs are preserved byte-for-byte; the new ACE
    is appended to the DACL. Ownership and group SID are preserved when present.
    """
    if not original or len(original) < 20:
        raise ValueError("original security descriptor is missing or malformed")
    if original[0] != 1:
        raise ValueError(f"unsupported security descriptor revision: {original[0]}")
    control = int.from_bytes(original[2:4], "little")
    offset_owner = int.from_bytes(original[4:8], "little")
    offset_group = int.from_bytes(original[8:12], "little")
    offset_dacl = int.from_bytes(original[16:20], "little")

    owner_sid = ""
    group_sid = ""
    if keep_owner and offset_owner and offset_owner < len(original):
        size = _sid_length(original[offset_owner:])
        if size:
            owner_sid = sid_to_str(original[offset_owner:offset_owner + size])
    if keep_owner and offset_group and offset_group < len(original):
        size = _sid_length(original[offset_group:])
        if size:
            group_sid = sid_to_str(original[offset_group:offset_group + size])

    existing_aces = b""
    if offset_dacl and offset_dacl < len(original):
        acl_rev = original[offset_dacl]
        if acl_rev not in (2, 4):
            raise ValueError(f"unsupported ACL revision: {acl_rev}")
        ace_count = int.from_bytes(original[offset_dacl + 4:offset_dacl + 8], "little")
        pos = offset_dacl + 8
        for _ in range(ace_count):
            if pos + 4 > len(original):
                break
            ace_size = int.from_bytes(original[pos + 2:pos + 4], "little")
            if ace_size < 8 or pos + ace_size > len(original):
                break
            existing_aces += original[pos:pos + ace_size]
            pos += ace_size

    new_ace = build_ace(trustee_sid, mask, object_type=object_type)
    all_aces = existing_aces + new_ace
    return build_security_descriptor(
        dacl_aces=_split_aces(all_aces),
        owner_sid=owner_sid,
        group_sid=group_sid,
        control=control,
    )


def _split_aces(ace_blob: bytes) -> list[bytes]:
    out: list[bytes] = []
    pos = 0
    while pos + 4 <= len(ace_blob):
        size = int.from_bytes(ace_blob[pos + 2:pos + 4], "little")
        if size < 8 or pos + size > len(ace_blob):
            break
        out.append(ace_blob[pos:pos + size])
        pos += size
    return out


def build_owner_descriptor(owner_sid: str, original: bytes = b"") -> bytes:
    """Build a descriptor that sets the owner while preserving the DACL."""
    control = 0x8000  # SE_SELF_RELATIVE
    if original and len(original) >= 20:
        control = int.from_bytes(original[2:4], "little") | 0x8000
        offset_dacl = int.from_bytes(original[16:20], "little")
        offset_group = int.from_bytes(original[8:12], "little")
        dacl_aces = None
        if offset_dacl and offset_dacl + 8 <= len(original):
            ace_count = int.from_bytes(original[offset_dacl + 4:offset_dacl + 8], "little")
            pos = offset_dacl + 8
            ace_bytes = b""
            for _ in range(ace_count):
                if pos + 4 > len(original):
                    break
                size = int.from_bytes(original[pos + 2:pos + 4], "little")
                if size < 8 or pos + size > len(original):
                    break
                ace_bytes += original[pos:pos + size]
                pos += size
            dacl_aces = _split_aces(ace_bytes)
        group_sid = ""
        if offset_group and offset_group < len(original):
            size = _sid_length(original[offset_group:])
            if size:
                group_sid = sid_to_str(original[offset_group:offset_group + size])
        return build_security_descriptor(
            dacl_aces=dacl_aces,
            owner_sid=owner_sid,
            group_sid=group_sid,
            control=control,
        )
    return build_security_descriptor(owner_sid=owner_sid, control=0x8000)
