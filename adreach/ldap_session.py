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


def _escape_filter(value: str) -> str:
    replacements = {"\\": "\\5c", "*": "\\2a", "(": "\\28", ")": "\\29", "\x00": "\\00"}
    return "".join(replacements.get(ch, ch) for ch in value)
