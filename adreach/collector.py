"""LDAP collector with read-only, DACL-aware queries."""
from __future__ import annotations

import base64
import logging
from typing import Any
from urllib.parse import urlparse

log = logging.getLogger("adreach.collector")

# Fixed ports per URL scheme — no free-form host/port injection from target data.
_ALLOWED_PORTS = {389, 636, 3268, 3269}
_ALLOWED_SCHEMES = {"ldap", "ldaps"}


def parse_ldap_url(url: str) -> tuple[str, int, bool]:
    """Return (host, port, use_ssl) and reject anything outside LDAP schemes."""
    if "://" not in url:
        url = "ldap://" + url
    parsed = urlparse(url)
    if parsed.scheme not in _ALLOWED_SCHEMES:
        raise ValueError(f"unsupported LDAP scheme: {parsed.scheme!r}")
    if not parsed.hostname:
        raise ValueError("LDAP URL has no host")
    port = parsed.port or (636 if parsed.scheme == "ldaps" else 389)
    if port not in _ALLOWED_PORTS:
        raise ValueError(f"LDAP port not allowed: {port}")
    return parsed.hostname, port, parsed.scheme == "ldaps"


def _esc(value: str) -> str:
    """RFC 4515 LDAP filter escaping."""
    replacements = {
        "\\": "\\5c",
        "*": "\\2a",
        "(": "\\28",
        ")": "\\29",
        "\x00": "\\00",
    }
    return "".join(replacements.get(ch, ch) for ch in value)


def _first(entry: Any, attr: str, default: Any = None) -> Any:
    value = entry.get(attr)
    if value is None:
        return default
    if isinstance(value, list):
        return value[0] if value else default
    return value


def _as_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, (list, tuple, set)):
        return [str(v) for v in value if v is not None]
    return [str(value)]


class LDAPCollector:
    """Collect users, groups, computers, OUs and ACLs from Active Directory.

    The collector is read-only: it binds with the provided account and issues
    only LDAP searches used for path analysis.
    """

    def __init__(self, server_url: str, base_dn: str, username: str, password: str):
        self.server_url = server_url
        self.base_dn = base_dn
        self.username = username
        self.password = password

    def _connect(self):
        try:
            import ldap3  # type: ignore
        except ImportError as exc:  # pragma: no cover - dependency check
            raise RuntimeError("ldap3 is required: pip install ldap3") from exc

        host, port, use_ssl = parse_ldap_url(self.server_url)
        server = ldap3.Server(host, port=port, use_ssl=use_ssl, get_info=ldap3.ALL)
        conn = ldap3.Connection(
            server,
            user=self.username,
            password=self.password,
            authentication=ldap3.SIMPLE,
            auto_bind=True,
            read_only=True,
        )
        return ldap3, conn

    def collect(self) -> dict[str, Any]:
        ldap3, conn = self._connect()
        try:
            objects = []
            seen: set[str] = set()
            for item in self._search_objects(ldap3, conn):
                if item.dn in seen:
                    continue
                seen.add(item.dn)
                objects.append(item)
            return {
                "base_dn": self.base_dn,
                "server": self.server_url,
                "objects": [obj.to_dict() for obj in objects],
            }
        finally:
            try:
                conn.unbind()
            except Exception:
                pass

    def _search_objects(self, ldap3, conn):
        from .model import ADObject

        base = self.base_dn
        filt = "(|(objectClass=user)(objectClass=group)(objectClass=computer)(objectClass=organizationalUnit)(objectClass=groupPolicyContainer))"
        conn.search(
            search_base=base,
            search_filter=filt,
            search_scope=ldap3.SUBTREE,
            attributes=[
                "*",
                "nTSecurityDescriptor",
                "member",
                "memberOf",
                "userAccountControl",
                "description",
                "sAMAccountName",
                "distinguishedName",
                "objectSid",
                "objectClass",
                "servicePrincipalName",
                "adminCount",
                "msDS-AllowedToDelegateTo",
            ],
            size_limit=0,
            paged_size=500,
        )
        while True:
            for entry in conn.entries:
                yield self._entry_to_object(entry, base)
            cookie = conn.result.get("controls", {}).get("1.2.840.113556.1.4.319", {}).get("value", {}).get("cookie")
            if not cookie:
                break
            conn.search(
                search_base=base,
                search_filter=filt,
                search_scope=ldap3.SUBTREE,
                attributes=[
                    "*",
                    "nTSecurityDescriptor",
                    "member",
                    "memberOf",
                    "userAccountControl",
                    "description",
                    "sAMAccountName",
                    "distinguishedName",
                    "objectSid",
                    "objectClass",
                    "servicePrincipalName",
                    "adminCount",
                    "msDS-AllowedToDelegateTo",
                ],
                size_limit=0,
                paged_size=500,
                paged_cookie=cookie,
            )

    def _entry_to_object(self, entry: Any, base_dn: str) -> Any:
        from .model import ADObject

        attrs = entry.entry_attributes_as_dict
        dn = str(attrs.get("distinguishedName", [entry.entry_dn])[0])
        classes = [c.lower() for c in _as_list(attrs.get("objectClass"))]
        if "group" in classes:
            kind = "group"
        elif "computer" in classes:
            kind = "computer"
        elif "user" in classes:
            kind = "user"
        elif "organizationalunit" in classes:
            kind = "ou"
        elif "groupPolicyContainer" in classes:
            kind = "gpo"
        else:
            kind = "unknown"

        obj = ADObject(
            dn=dn,
            kind=kind,
            name=_first(attrs, "name", "") or "",
            sam=_first(attrs, "sAMAccountName", "") or "",
            sid=entry_sid(entry) if hasattr(entry, "entry_get_attributes_dict") else "",
            domain=domain_from_dn(dn),
            description=_first(attrs, "description", "") or "",
            enabled=True,
            admin_count=str(_first(attrs, "adminCount", "0")) == "1",
            service_principal_names=_as_list(attrs.get("servicePrincipalName")),
            member_of=_as_list(attrs.get("memberOf")),
            members=_as_list(attrs.get("member")),
            aces=self._parse_aces(_first(attrs, "nTSecurityDescriptor")),
            user_account_control=int(_first(attrs, "userAccountControl", 0) or 0),
            allows_to_delegate_to=_as_list(attrs.get("msDS-AllowedToDelegateTo")),
        )
        return obj

    def _parse_aces(self, raw: Any) -> list[dict[str, Any]]:
        """Best-effort parse of nTSecurityDescriptor into normalized ACEs."""
        if raw is None:
            return []
        # ldap3 may return bytes or a parsed security descriptor object.
        try:
            from ldap3.utils.conv import escape_filter_chars  # noqa: F401
        except Exception:
            pass
        out: list[dict[str, Any]] = []
        # Keep raw metadata so downstream rules can be extended without re-querying.
        if isinstance(raw, (bytes, bytearray)):
            out.append({"trustee": "", "right": "nTSecurityDescriptor", "raw_b64": base64.b64encode(raw).decode()})
        elif isinstance(raw, dict):
            for ace in raw.get("aces", []):
                if isinstance(ace, dict):
                    out.append(
                        {
                            "trustee": ace.get("trustee", ace.get("SID", "")),
                            "right": ace.get("right", ace.get("access", "")),
                            "object_type": ace.get("object_type", ""),
                        }
                    )
        return out


def entry_sid(entry: Any) -> str:
    try:
        sid = entry["objectSid"].value
        if isinstance(sid, (bytes, bytearray)):
            return "S-" + "-".join(str(b) for b in sid)
        return str(sid or "")
    except Exception:
        return ""


def domain_from_dn(dn: str) -> str:
    parts = []
    for rdn in dn.split(","):
        rdn = rdn.strip()
        if rdn.lower().startswith("dc="):
            parts.append(rdn[3:])
    return ".".join(parts)
