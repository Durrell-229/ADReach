"""BloodHound legacy JSON importer (SharpHound / bloodhound-python) for ADReach.

Accepts a ``.zip`` archive, a directory or a single ``.json`` file produced by
BloodHound collectors and maps it onto ADReach's canonical :class:`ADObject`
model, so ``adreach paths`` / ``adreach exploit`` / ``adreach export`` work on
the result.
"""
from __future__ import annotations

import json
import re
import zipfile
from pathlib import Path
from typing import Any

from .model import ADObject

_FILE_KINDS: dict[str, str] = {
    "users": "user",
    "groups": "group",
    "computers": "computer",
    "ous": "ou",
    "domains": "domain",
    "gpos": "gpo",
    "containers": "container",
}

_UAC_DISABLED = 0x0002
_UAC_PWD_NEVER_EXPIRES = 0x00010000
_UAC_UNCONSTRAINED = 0x00080000
_UAC_SENSITIVE = 0x00100000
_UAC_DONT_REQ_PREAUTH = 0x00400000
_UAC_TRUSTED_TO_AUTH = 0x01000000

# BloodHound RightName -> ADReach normalized right (see graph.EDGE_RULES).
_RIGHT_MAP: dict[str, str] = {
    "genericall": "GENERIC_ALL",
    "genericwrite": "GENERIC_WRITE",
    "writedacl": "WRITE_DACL",
    "writeowner": "WRITE_OWNER",
    "owns": "WRITE_OWNER",
    "forcechangepassword": "FORCE_CHANGE_PASSWORD",
    "genericread": "GENERIC_READ",
}

_KNOWN_CANONICAL_RIGHTS = frozenset(_RIGHT_MAP.values())


def _bucket_from_filename(name: str) -> str | None:
    stem = Path(name).stem.lower()
    stem = re.sub(r"^\d+[_-]?", "", stem)
    for key in sorted(_FILE_KINDS, key=len, reverse=True):
        if stem == key or stem.endswith(f"_{key}") or stem.endswith(f"-{key}"):
            return _FILE_KINDS[key]
    return None


def _iter_records(raw: Any) -> list[dict[str, Any]]:
    if isinstance(raw, dict):
        if isinstance(raw.get("data"), list):
            return [item for item in raw["data"] if isinstance(item, dict)]
        return [raw]
    if isinstance(raw, list):
        return [item for item in raw if isinstance(item, dict)]
    return []


def _sniff_kind(item: dict[str, Any]) -> str:
    props = item.get("Properties") or {}
    declared = str(item.get("ObjectType") or props.get("objecttype") or "").strip().lower()
    if declared in _FILE_KINDS.values():
        return declared
    if "Members" in item or "member" in item:
        return "group"
    if str(props.get("unconstraineddelegation", "")).lower() == "true" or str(
        props.get("samaccountname", "")
    ).endswith("$"):
        return "computer"
    if "dontreqpreauth" in props or "admincount" in props or "serviceprincipalnames" in props:
        return "user"
    return "unknown"


def _ingest(name: str, raw: Any, buckets: dict[str, list[dict[str, Any]]]) -> None:
    kind = _bucket_from_filename(name)
    for item in _iter_records(raw):
        target = kind or _sniff_kind(item)
        buckets.setdefault(target, []).append(item)


def load_bloodhound(path: str | Path) -> dict[str, list[dict[str, Any]]]:
    """Read a BloodHound export (ZIP, folder or JSON file) into typed buckets."""
    src = Path(path)
    if not src.exists():
        raise FileNotFoundError(f"BloodHound input not found: {src}")
    buckets: dict[str, list[dict[str, Any]]] = {}
    if src.is_dir():
        files = sorted(src.glob("*.json"))
        if not files:
            raise ValueError(f"no JSON files in directory: {src}")
        for file in files:
            with file.open(encoding="utf-8") as handle:
                _ingest(file.name, json.load(handle), buckets)
        return buckets
    if src.suffix.lower() == ".zip":
        try:
            with zipfile.ZipFile(src) as archive:
                names = [n for n in archive.namelist() if n.lower().endswith(".json")]
                if not names:
                    raise ValueError(f"no JSON entries in archive: {src}")
                for name in names:
                    with archive.open(name) as handle:
                        _ingest(name, json.loads(handle.read().decode("utf-8")), buckets)
        except zipfile.BadZipFile as exc:
            raise ValueError(f"invalid ZIP archive: {src}") from exc
        return buckets
    with src.open(encoding="utf-8") as handle:
        data = json.load(handle)
    if isinstance(data, dict) and isinstance(data.get("data"), list) and "Properties" not in data:
        _ingest(src.name, data["data"], buckets)
    elif _bucket_from_filename(src.name) is None and isinstance(data, list):
        for item in _iter_records(data):
            kind = _sniff_kind(item)
            buckets.setdefault(kind, []).append(item)
    else:
        _ingest(src.name, data, buckets)
    return buckets


def _base_dn_from_domain(domain: str) -> str:
    parts = [part for part in domain.strip().strip(".").lower().split(".") if part]
    return ",".join(f"DC={part}" for part in parts)


def _clean(value: Any) -> str:
    return "" if value is None else str(value).strip()


def _escape(value: str) -> str:
    return value.replace("\\", "\\\\").replace(",", "\\,").replace("+", "\\+")


def _principal_name(props: dict[str, Any]) -> str:
    name = _clean(props.get("name"))
    if "@" in name:
        name = name.split("@", 1)[0]
    return name


def _sid_map(buckets: dict[str, list[dict[str, Any]]]) -> dict[str, str]:
    """Map BloodHound SIDs (ObjectIdentifier) to their eventual DN."""
    mapping: dict[str, str] = {}
    for items in buckets.values():
        for item in items:
            sid = _clean(item.get("ObjectIdentifier"))
            props = item.get("Properties") or {}
            dn = _clean(props.get("distinguishedname") or props.get("dn"))
            if sid and dn and sid not in mapping:
                mapping[sid] = dn
    return mapping


def _map_aces(item: dict[str, Any]) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    mapped: list[dict[str, Any]] = []
    unmapped: list[dict[str, Any]] = []
    raw_aces = item.get("Aces") or item.get("ACLs") or []
    for ace in raw_aces:
        if not isinstance(ace, dict):
            continue
        right = _clean(ace.get("RightName") or ace.get("right"))
        trustee = _clean(
            ace.get("PrincipalSID")
            or ace.get("PrincipalSid")
            or ace.get("trustee")
            or ace.get("SID")
        )
        canonical = _RIGHT_MAP.get(right.lower())
        if not canonical:
            candidate = right.upper().replace("-", "_")
            if candidate in _KNOWN_CANONICAL_RIGHTS:
                canonical = candidate
        if canonical and trustee:
            entry: dict[str, Any] = {
                "trustee": trustee,
                "right": canonical,
                "inherited": bool(ace.get("IsInherited", False)),
                "source": "bloodhound",
            }
            object_type = _clean(ace.get("AffectedObjectType") or ace.get("ObjectType"))
            if object_type:
                entry["object_type"] = object_type
            mapped.append(entry)
        else:
            unmapped.append(ace)
    return mapped, unmapped


def import_bloodhound(
    path: str | Path,
    *,
    base_dn: str | None = None,
    domain: str | None = None,
) -> dict[str, Any]:
    """Convert a BloodHound export to ADReach's collected-graph JSON layout."""
    buckets = load_bloodhound(path)
    if not any(buckets.values()):
        raise ValueError(f"no BloodHound objects found in: {path}")

    domains = buckets.get("domain", [])
    detected_domain = ""
    detected_base = ""
    for item in domains:
        props = item.get("Properties") or {}
        if not detected_domain:
            detected_domain = _clean(props.get("domain") or props.get("name"))
        if not detected_base:
            detected_base = _clean(props.get("distinguishedname") or props.get("dn"))
    if not detected_domain:
        for items in buckets.values():
            for item in items:
                props = item.get("Properties") or {}
                candidate = _clean(props.get("domain"))
                if candidate:
                    detected_domain = candidate
                    break
            if detected_domain:
                break
    domain = (domain or detected_domain).strip()
    if not base_dn and detected_base:
        base_dn = detected_base
    if not base_dn and domain:
        base_dn = _base_dn_from_domain(domain)
    base_dn = (base_dn or "DC=local").strip().strip(",")
    domain = domain or ".".join(
        part.split("=", 1)[1] for part in base_dn.split(",") if part.upper().startswith("DC=")
    )

    sid_to_dn = _sid_map(buckets)
    objects: dict[str, ADObject] = {}
    raw_members: dict[str, list[str]] = {}
    counters = {"user": 0, "group": 0, "computer": 0, "ou": 0, "gpo": 0, "container": 0, "domain": 0}

    def default_dn(kind: str, label: str, sid: str) -> str:
        safe = _escape(label or sid[-12:] or "object")
        if kind == "domain":
            return base_dn
        if kind == "user":
            return f"CN={safe},CN=Users,{base_dn}"
        if kind == "group":
            return f"CN={safe},CN=Users,{base_dn}"
        if kind == "computer":
            return f"CN={safe},CN=Computers,{base_dn}"
        if kind == "ou":
            return f"OU={safe},{base_dn}"
        if kind == "gpo":
            return f"CN={safe},CN=Policies,CN=System,{base_dn}"
        return f"CN={safe},{base_dn}"

    # Pass 1: create normalized objects and register SIDs.
    for kind, items in buckets.items():
        if kind not in _FILE_KINDS.values() and kind != "unknown":
            continue
        for item in items:
            props = item.get("Properties") or {}
            sid = _clean(item.get("ObjectIdentifier"))
            raw_name = _clean(props.get("name"))
            dn = _clean(props.get("distinguishedname") or props.get("dn"))
            sam = _clean(props.get("samaccountname"))
            display = _clean(props.get("displayname"))

            if kind == "user":
                sam = sam or _principal_name(props) or _clean(props.get("name"))
                label = display or sam
            elif kind == "group":
                sam = sam or _principal_name(props) or raw_name
                label = display or sam
            elif kind == "computer":
                sam = sam or raw_name.split(".", 1)[0]
                label = display or _principal_name(props) or raw_name or sam
            else:
                sam = sam or _principal_name(props)
                label = display or _principal_name(props) or raw_name

            if not dn:
                dn = default_dn(kind, sam or label, sid)
            if not label:
                label = sam or sid or dn
            if dn in objects:
                # Duplicate placeholder object (e.g. built-in well-known SID):
                # keep the first, skip the duplicate.
                if sid and sid not in sid_to_dn:
                    sid_to_dn[sid] = dn
                continue
            if sid and sid not in sid_to_dn:
                sid_to_dn[sid] = dn

            aces, unmapped_aces = _map_aces(item)
            enabled = props.get("enabled", True)
            if isinstance(enabled, str):
                enabled = enabled.strip().lower() not in ("false", "0", "no")
            uac = 0
            if not enabled:
                uac |= _UAC_DISABLED
            if props.get("pwdneverexpires"):
                uac |= _UAC_PWD_NEVER_EXPIRES
            if props.get("sensitive"):
                uac |= _UAC_SENSITIVE
            if props.get("dontreqpreauth"):
                uac |= _UAC_DONT_REQ_PREAUTH
            if props.get("unconstraineddelegation"):
                uac |= _UAC_UNCONSTRAINED
            if props.get("trustedtoauth"):
                uac |= _UAC_TRUSTED_TO_AUTH

            allowed: list[str] = []
            props_allowed = props.get("allowedtodelegate") or []
            if isinstance(props_allowed, str):
                props_allowed = [props_allowed]
            allowed.extend(_clean(v) for v in props_allowed if _clean(v))
            for entry in item.get("AllowedToDelegate") or []:
                if isinstance(entry, dict):
                    target = _clean(entry.get("ObjectIdentifier") or entry.get("ObjectType"))
                    if target:
                        allowed.append(target)
                elif isinstance(entry, str) and entry.strip():
                    allowed.append(entry.strip())

            delegates_to: list[str] = []
            for entry in item.get("AllowedToAct") or []:
                if isinstance(entry, dict):
                    principal = _clean(entry.get("ObjectIdentifier"))
                    if principal:
                        delegates_to.append(principal)
                elif isinstance(entry, str) and entry.strip():
                    delegates_to.append(entry.strip())

            spns = props.get("serviceprincipalnames") or []
            if isinstance(spns, str):
                spns = [spns]

            extra: dict[str, Any] = {}
            if props.get("domain"):
                extra["domain"] = props["domain"]
            for flag in ("highvalue", "dontreqpreauth", "pwdneverexpires", "sensitive",
                         "unconstraineddelegation", "trustedtoauth"):
                if flag in props:
                    extra[flag] = props[flag]
            if unmapped_aces:
                extra["bloodhound_aces"] = unmapped_aces
            if item.get("SPNTargets"):
                extra["spn_targets"] = item["SPNTargets"]
            if item.get("PrimaryGroupSID"):
                extra["primary_group_sid"] = item["PrimaryGroupSID"]

            obj = ADObject(
                dn=dn,
                kind=kind,
                name=label,
                sam=sam,
                sid=sid,
                domain=_clean(props.get("domain")) or domain,
                description=_clean(props.get("description")),
                enabled=bool(enabled),
                admin_count=bool(props.get("admincount", False)),
                service_principal_names=[_clean(v) for v in spns if _clean(v)],
                aces=aces,
                user_account_control=uac,
                delegates_to=sorted(set(delegates_to)),
                allows_to_delegate_to=sorted(set(allowed)),
                extra=extra,
            )
            objects[dn] = obj
            counters[kind] = counters.get(kind, 0) + 1

            member_ids: list[str] = []
            for member in item.get("Members") or []:
                if isinstance(member, dict):
                    value = _clean(member.get("ObjectIdentifier") or member.get("distinguishedname"))
                else:
                    value = _clean(member)
                if value:
                    member_ids.append(value)
            if member_ids:
                raw_members[dn] = member_ids

            for parent in item.get("MemberOf") or []:
                if isinstance(parent, dict):
                    value = _clean(parent.get("ObjectIdentifier") or parent.get("distinguishedname"))
                else:
                    value = _clean(parent)
                if value and (sid_to_dn.get(value) or value) not in obj.member_of:
                    obj.member_of.append(sid_to_dn.get(value) or value)

    # Pass 2: resolve group Members (SIDs) to DNs / sAM names and fill member_of.
    for group_dn, member_ids in raw_members.items():
        group = objects.get(group_dn)
        if group is None:
            continue
        resolved_members: set[str] = set()
        for member in member_ids:
            target_dn = sid_to_dn.get(member) or member
            resolved_members.add(target_dn)
            member_obj = objects.get(target_dn)
            if member_obj is not None:
                member_obj.member_of.append(group_dn)
        group.members = sorted(resolved_members)

    return {
        "base_dn": base_dn,
        "server": "bloodhound-import",
        "source": str(path),
        "objects": [obj.to_dict() for obj in objects.values()],
    }


def summarize(data: dict[str, Any]) -> dict[str, Any]:
    """Return per-kind object counts for reports."""
    counts: dict[str, int] = {}
    for obj in data.get("objects", []):
        kind = obj.get("kind", "unknown")
        counts[kind] = counts.get(kind, 0) + 1
    return {"total": len(data.get("objects", [])), "kinds": counts}
