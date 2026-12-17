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
_LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}


def parse_ldap_url(url: str, allow_lab_port: bool = False) -> tuple[str, int, bool]:
    """Return (host, port, use_ssl) and reject anything outside LDAP schemes.

    ``allow_lab_port`` is reserved for the local lab test mode: loopback
    servers may listen on a non-standard port (e.g. 1389). It never permits a
    non-loopback host.
    """
    if "://" not in url:
        url = "ldap://" + url
    parsed = urlparse(url)
    if parsed.scheme not in _ALLOWED_SCHEMES:
        raise ValueError(f"unsupported LDAP scheme: {parsed.scheme!r}")
    if not parsed.hostname:
        raise ValueError("LDAP URL has no host")
    port = parsed.port or (636 if parsed.scheme == "ldaps" else 389)
    if port not in _ALLOWED_PORTS:
        if not (allow_lab_port and parsed.hostname in _LOOPBACK_HOSTS):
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

        import os

        host, port, use_ssl = parse_ldap_url(
            self.server_url, allow_lab_port=os.environ.get("ADREACH_LAB_MODE") == "1"
        )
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
        dn_values = attrs.get("distinguishedName") or [entry.entry_dn]
        dn = str(dn_values[0])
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
            sid=_first(attrs, "objectSid", "") or "",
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
        """Parse nTSecurityDescriptor bytes into normalized ACE dictionaries."""
        from .security_descriptor import parse_security_descriptor

        if raw is None:
            return []
        if isinstance(raw, (bytes, bytearray)):
            raw = bytes(raw)
        elif isinstance(raw, str):
            raw = raw.encode("latin1", "ignore")
        elif isinstance(raw, dict):
            return [
                {
                    "trustee": ace.get("trustee", ace.get("SID", "")),
                    "right": ace.get("right", ace.get("access", "")),
                    "object_type": ace.get("object_type", ""),
                }
                for ace in raw.get("aces", [])
                if isinstance(ace, dict)
            ]
        try:
            return parse_security_descriptor(raw)
        except Exception as exc:  # keep raw fallback for non-standard DCs
            log.warning("could not parse security descriptor: %s", exc)
            return [
                {
                    "trustee": "",
                    "right": "nTSecurityDescriptor",
                    "raw_b64": base64.b64encode(raw).decode(),
                }
            ]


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
