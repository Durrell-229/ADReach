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

# Extended right GUID -> human label.
EXTENDED_RIGHTS: dict[str, str] = {
    "00299570-246d-11d0-a768-00aa006e0529": "FORCE_CHANGE_PASSWORD",
    "ab721a53-1e2f-11d0-9819-00aa0040529b": "USER_FORCE_PASSWORD",
    "bf9679c0-0de6-11d0-a285-00aa003049e2": "SELF_MEMBERSHIP",
    "f3a64788-5306-11d1-a9c5-0000f80367c1": "VALIDATED_WRITE",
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
        sid_len = _sid_length(body[4:])
        sid = sid_to_str(body[4:4 + sid_len])
        rest = body[4 + sid_len:]
        object_type = ""
        inherited_type = ""
        if ace_type in (5, 6, 7, 8, 15, 16) and ace_flags & 0x0001:
            # Object ACEs carry optional ObjectType and InheritedObjectType GUIDs.
            idx = 0
            if len(rest) >= 16:
                object_type = _guid(rest[idx:idx + 16])
                idx += 16
                if ace_flags & 0x0002 and len(rest) >= idx + 16:
                    inherited_type = _guid(rest[idx:idx + 16])
        if not sid:
            pos += ace_size
            continue
        rights = _mask_to_rights(mask, object_type, inherited_type)
        out.append(
            {
                "trustee": sid,
                "right": " ".join(rights),
                "mask": mask,
                "ace_type": "deny" if ace_type in (0x01, 0x06, 0x0A) or ace_type in (6, 8) else "allow",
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
