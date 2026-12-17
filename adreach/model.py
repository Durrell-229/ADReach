"""Canonical AD object model used by collector and graph engine."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass
class ADObject:
    """A normalized Active Directory object.

    ``dn`` is the stable identity. ``kind`` is one of: user, group, computer,
    ou, domain, gpo, container, unknown.
    """

    dn: str
    kind: str = "unknown"
    name: str = ""
    sam: str = ""
    sid: str = ""
    domain: str = ""
    description: str = ""
    enabled: bool = True
    admin_count: bool = False
    service_principal_names: list[str] = field(default_factory=list)
    member_of: list[str] = field(default_factory=list)
    members: list[str] = field(default_factory=list)
    # ACL: list of dicts {trustee, right, object_type?}
    aces: list[dict[str, Any]] = field(default_factory=list)
    # ADCS / delegation metadata
    user_account_control: int = 0
    delegates_to: list[str] = field(default_factory=list)
    allows_to_delegate_to: list[str] = field(default_factory=list)
    extra: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "dn": self.dn,
            "kind": self.kind,
            "name": self.name,
            "sam": self.sam,
            "sid": self.sid,
            "domain": self.domain,
            "description": self.description,
            "enabled": self.enabled,
            "admin_count": self.admin_count,
            "service_principal_names": sorted(self.service_principal_names),
            "member_of": sorted(self.member_of),
            "members": sorted(self.members),
            "aces": self.aces,
            "user_account_control": self.user_account_control,
            "delegates_to": sorted(self.delegates_to),
            "allows_to_delegate_to": sorted(self.allows_to_delegate_to),
            "extra": self.extra,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "ADObject":
        return cls(
            dn=data.get("dn", ""),
            kind=data.get("kind", "unknown"),
            name=data.get("name", ""),
            sam=data.get("sam", ""),
            sid=data.get("sid", ""),
            domain=data.get("domain", ""),
            description=data.get("description", ""),
            enabled=bool(data.get("enabled", True)),
            admin_count=bool(data.get("admin_count", False)),
            service_principal_names=list(data.get("service_principal_names", [])),
            member_of=list(data.get("member_of", [])),
            members=list(data.get("members", [])),
            aces=list(data.get("aces", [])),
            user_account_control=int(data.get("user_account_control", 0)),
            delegates_to=list(data.get("delegates_to", [])),
            allows_to_delegate_to=list(data.get("allows_to_delegate_to", [])),
            extra=dict(data.get("extra", {})),
        )

    def label(self) -> str:
        if self.sam:
            return self.sam
        if self.name:
            return self.name
        return self.dn.split(",")[0].split("=")[-1] if self.dn else "(unknown)"
