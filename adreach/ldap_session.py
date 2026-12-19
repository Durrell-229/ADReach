"""Read/write LDAP session used by the collection and exploit engines."""
from __future__ import annotations

import logging
from typing import Any, Iterable

from .collector import parse_ldap_url

log = logging.getLogger("adreach.ldap")

# Attributes we ask AD to return when walking the directory.
DEFAULT_ATTRIBUTES = [
    "distinguishedName",
    "objectClass",
    "name",
    "sAMAccountName",
    "userPrincipalName",
    "objectSid",
    "member",
    "memberOf",
    "description",
    "userAccountControl",
    "adminCount",
    "servicePrincipalName",
    "msDS-AllowedToDelegateTo",
    "nTSecurityDescriptor",
]

OBJECT_FILTER = (
    "(|(objectClass=user)(objectClass=group)(objectClass=computer)"
    "(objectClass=organizationalUnit)(objectClass=groupPolicyContainer))"
)


class LDAPSession:
    """Thin wrapper around an ldap3 connection.

    The session never constructs command strings from target data: every
    query is parameterized and remote paths are resolved to known DNs.
    """

    def __init__(self, server_url: str, base_dn: str, username: str, password: str,
                 use_ssl: bool | None = None, allow_writes: bool = False):
        self.server_url = server_url
        self.base_dn = base_dn
        self.username = username
        self.password = password
        self.allow_writes = allow_writes
        self._ldap3 = None
        self._server = None
        self._conn = None
        self._use_ssl = use_ssl

    def connect(self) -> "LDAPSession":
        try:
            import ldap3  # type: ignore
        except ImportError as exc:  # pragma: no cover
            raise RuntimeError("ldap3 is required: pip install ldap3") from exc
        import os

        host, port, ssl = parse_ldap_url(
            self.server_url, allow_lab_port=os.environ.get("ADREACH_LAB_MODE") == "1"
        )
        if self._use_ssl is not None:
            ssl = self._use_ssl
        self._ldap3 = ldap3
        self._server = ldap3.Server(host, port=port, use_ssl=ssl, get_info=ldap3.ALL)
        self._conn = ldap3.Connection(
            self._server,
            user=self.username,
            password=self.password,
            authentication=ldap3.SIMPLE,
            auto_bind=True,
            read_only=not self.allow_writes,
            receive_timeout=20,
        )
        return self

    def close(self) -> None:
        if self._conn is not None:
            try:
                self._conn.unbind()
            except Exception:
                pass
            self._conn = None

    def __enter__(self) -> "LDAPSession":
        return self.connect()

    def __exit__(self, *exc: Any) -> None:
        self.close()

    # --- reads --------------------------------------------------------------
    @property
    def connection(self):
        if self._conn is None:
            raise RuntimeError("LDAP session is not connected")
        return self._conn

    def search(self, search_filter: str, base: str | None = None,
               attributes: list[str] | None = None, scope: str = "SUBTREE",
               size_limit: int = 0) -> list[Any]:
        ldap3 = self._ldap3
        scope_map = {
            "BASE": ldap3.BASE,
            "LEVEL": ldap3.LEVEL,
            "SUBTREE": ldap3.SUBTREE,
        }
        self.connection.search(
            search_base=base or self.base_dn,
            search_filter=search_filter,
            search_scope=scope_map.get(scope, ldap3.SUBTREE),
            attributes=attributes or ["*"],
            size_limit=size_limit,
            paged_size=500,
        )
        entries = list(self.connection.entries)
        return entries

    def resolve_dn(self, identifier: str) -> str | None:
        """Resolve a sam/UPN/SID/DN to a canonical DN by querying the server."""
        if not identifier:
            return None
        text = identifier.strip()
        # Direct DN check.
        self.connection.search(
            search_base=self.base_dn,
            search_filter="(distinguishedName=%s)" % _escape_filter(text),
            attributes=["distinguishedName"],
            size_limit=2,
        )
        if self.connection.entries:
            return str(self.connection.entries[0].entry_dn)
        sam_needle = text
        if "\\" in sam_needle:
            sam_needle = sam_needle.split("\\", 1)[1]
        if "@" in sam_needle:
            sam_needle = sam_needle.split("@", 1)[0]
        filters = [
            "(sAMAccountName=%s)" % _escape_filter(sam_needle),
            "(userPrincipalName=%s)" % _escape_filter(text),
            "(objectSid=%s)" % _escape_filter(text),
            "(name=%s)" % _escape_filter(text),
        ]
        for flt in filters:
            self.connection.search(
                search_base=self.base_dn,
                search_filter=flt,
                attributes=["distinguishedName"],
                size_limit=2,
            )
            if self.connection.entries:
                return str(self.connection.entries[0].entry_dn)
        return None

    # --- writes -------------------------------------------------------------
    def _guard_write(self) -> None:
        if not self.allow_writes:
            raise PermissionError(
                "LDAP session is read-only; writes require an authorized exploit run"
            )

    def _modify_ok(self, dn: str, changes: dict[str, list[Any]]) -> bool:
        """Issue a modify and check the LDAP result code.

        ldap3's ``Connection.modify`` return value is not reliable across
        versions: some return ``False`` even when the server responds with
        ``result=0``. The authoritative signal is ``connection.result``.
        """
        self.connection.modify(dn, changes)
        return int(self.connection.result.get("result", 1)) == 0

    # --- visibility on the server ------------------------------------------
    def _domain_functional_level(self, base_dn: str) -> str:
        """Return the domain's ms-DS-Behavior-Version or an empty string."""
        try:
            entries = self.search(
                "(objectClass=domainDNS)",
                base=base_dn,
                attributes=["ms-DS-Behavior-Version"],
                scope="BASE",
                size_limit=1,
            )
        except Exception:
            return ""
        if not entries:
            return ""
        raw = getattr(entries[0], "entry_attributes_as_dict", {}).get("ms-DS-Behavior-Version")
        if raw:
            value = raw[0] if isinstance(raw, list) else raw
            return str(value)
        return ""

    def supported_control_oids(self) -> set[str]:
        """RootDSE supportedControl OIDs (e.g. 1.2.840.113556.1.4.319 paged)."""
        try:
            self.connection.search(
                search_base="",
                search_filter="(objectClass=*)",
                search_scope=self._ldap3.BASE,
                attributes=["supportedControl"],
                size_limit=1,
            )
            raw = self.connection.entries[0].entry_attributes_as_dict.get("supportedControl") or []
            return {str(x) for x in raw}
        except Exception:
            return set()

    def modify(self, dn: str, changes: dict[str, list[Any]]) -> bool:
        """Modify attributes on a DN. All writes pass through the write guard."""
        self._guard_write()
        return self._modify_ok(dn, changes)

    def add_member(self, group_dn: str, member_dn: str) -> bool:
        self._guard_write()
        return self._modify_ok(group_dn, {"member": [(self._ldap3.MODIFY_ADD, [member_dn])]})

    def remove_member(self, group_dn: str, member_dn: str) -> bool:
        self._guard_write()
        return self._modify_ok(group_dn, {"member": [(self._ldap3.MODIFY_DELETE, [member_dn])]})

    # --- delegation attributes ---------------------------------------------
    def set_allowed_to_delegate(self, account_dn: str, target_spn: str) -> bool:
        """Append an msDS-AllowedToDelegateTo value (constrained delegation)."""
        self._guard_write()
        return self._modify_ok(
            account_dn,
            {"msDS-AllowedToDelegateTo": [(self._ldap3.MODIFY_ADD, [target_spn])]},
        )

    def remove_allowed_to_delegate(self, account_dn: str, target_spn: str) -> bool:
        self._guard_write()
        return self._modify_ok(
            account_dn,
            {"msDS-AllowedToDelegateTo": [(self._ldap3.MODIFY_DELETE, [target_spn])]},
        )

    def set_rbcd(self, target_dn: str, raw_sd: bytes) -> bool:
        """Write msDS-AllowedToActOnBehalfOfOtherIdentity on a target object."""
        self._guard_write()
        return self._modify_ok(
            target_dn,
            {"msDS-AllowedToActOnBehalfOfOtherIdentity": [(self._ldap3.MODIFY_REPLACE, [raw_sd])]},
        )

    def set_password(self, user_dn: str, new_password: str, *, force_change: bool = False) -> bool:
        """Set an account password (not used without explicit confirmation)."""
        self._guard_write()
        # ldap3's modify_password encodes UTF-16LE and sets the AD password.
        ok = bool(self.connection.extend.standard.modify_password(user_dn, new_password))
        if ok and force_change:
            self.connection.modify(user_dn, {"pwdLastSet": [(self._ldap3.MODIFY_REPLACE, ["0"])]})
        return ok

    def add_spn(self, account_dn: str, spn: str) -> bool:
        self._guard_write()
        return self._modify_ok(
            account_dn, {"servicePrincipalName": [(self._ldap3.MODIFY_ADD, [spn])]}
        )

    def remove_spn(self, account_dn: str, spn: str) -> bool:
        self._guard_write()
        return self._modify_ok(
            account_dn, {"servicePrincipalName": [(self._ldap3.MODIFY_DELETE, [spn])]}
        )

    # --- security descriptor access (WriteOwner / WriteDACL) ----------------
    def read_attribute(self, dn: str, attribute: str) -> Any:
        """Read one raw attribute value from a DN (read-only)."""
        self.connection.search(
            search_base=dn,
            search_filter="(objectClass=*)",
            search_scope=self._ldap3.BASE,
            attributes=[attribute],
            size_limit=1,
        )
        if not self.connection.entries:
            return None
        entry = self.connection.entries[0]
        raw_map = entry.entry_attributes_as_dict
        values = raw_map.get(attribute)
        if values is not None:
            if isinstance(values, list):
                return values[0] if values else None
            return values
        try:
            value = entry[attribute].value
        except Exception:
            return None
        if isinstance(value, list):
            return value[0] if value else None
        return value

    def read_security_descriptor(self, dn: str) -> bytes | None:
        """Return the raw nTSecurityDescriptor bytes for a DN."""
        value = self.read_attribute(dn, "nTSecurityDescriptor")
        if value is None:
            return None
        if isinstance(value, (bytes, bytearray)):
            return bytes(value)
        if isinstance(value, dict):
            # Some ldap3 builds return a parsed wrapper; ask explicitly for the
            # raw value in that case.
            try:
                self.connection.search(
                    search_base=dn,
                    search_filter="(objectClass=*)",
                    search_scope=self._ldap3.BASE,
                    attributes=["nTSecurityDescriptor"],
                    size_limit=1,
                )
                raw = self.connection.entries[0].entry_attributes_as_dict.get("nTSecurityDescriptor")
                if raw:
                    return bytes(raw[0]) if isinstance(raw[0], (bytes, bytearray)) else None
            except Exception:
                return None
        return None

    def write_security_descriptor(self, dn: str, raw_sd: bytes) -> bool:
        """Replace nTSecurityDescriptor on a DN (authorized WriteDACL/WriteOwner only)."""
        self._guard_write()
        return self._modify_ok(
            dn, {"nTSecurityDescriptor": [(self._ldap3.MODIFY_REPLACE, [raw_sd])]}
        )

    def write_attribute(self, dn: str, attribute: str, value: Any) -> bool:
        self._guard_write()
        return self._modify_ok(dn, {attribute: [(self._ldap3.MODIFY_REPLACE, [value])]})

    def delete_attribute(self, dn: str, attribute: str) -> bool:
        """Remove all values of an attribute (used to restore RB CD state)."""
        self._guard_write()
        return self._modify_ok(dn, {attribute: [(self._ldap3.MODIFY_DELETE, [])]})

    def read_entry(self, dn: str, attributes: list[str]) -> dict[str, Any] | None:
        """Return raw attribute values for one DN (BASE scope, read-only)."""
        try:
            self.connection.search(
                search_base=dn,
                search_filter="(objectClass=*)",
                search_scope=self._ldap3.BASE,
                attributes=attributes,
                size_limit=1,
            )
        except Exception:
            return None
        if not self.connection.entries:
            return None
        return dict(self.connection.entries[0].entry_attributes_as_dict)


def _escape_filter(value: str) -> str:
    replacements = {"\\": "\\5c", "*": "\\2a", "(": "\\28", ")": "\\29", "\x00": "\\00"}
    return "".join(replacements.get(ch, ch) for ch in value)
