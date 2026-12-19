"""Path-of-least-privilege engine for Active Directory objects."""
from __future__ import annotations

from collections import deque
from dataclasses import dataclass
from typing import Any

from .model import ADObject


# Normalized privilege labels with severity (higher = more dangerous).
EDGE_RULES: list[dict[str, Any]] = [
    {
        "id": "member",
        "kind": "contains",
        "severity": 1,
        "label": "Member",
        "description": "Object is a member of the group.",
    },
    {
        "id": "generic-all",
        "kind": "ace",
        "match": {"right_contains": ["GENERIC_ALL", "ALL"]},
        "severity": 5,
        "label": "GenericAll",
        "description": "Full control over the target object.",
    },
    {
        "id": "write-dacl",
        "kind": "ace",
        "match": {"right_contains": ["WRITE_DACL", "WRITE_DAC", "WRITEOWNER"]},
        "severity": 5,
        "label": "WriteDACL",
        "description": "Can modify the target object's ACL.",
    },
    {
        "id": "write-owner",
        "kind": "ace",
        "match": {"right_contains": ["WRITE_OWNER", "TAKE_OWNERSHIP"]},
        "severity": 5,
        "label": "WriteOwner",
        "description": "Can take ownership of the target object.",
    },
    {
        "id": "generic-write",
        "kind": "ace",
        "match": {"right_contains": ["GENERIC_WRITE", "WRITE_PROPERTY", "WRITE"]},
        "severity": 3,
        "label": "GenericWrite",
        "description": "Can write properties on the target object.",
    },
    {
        "id": "force-change-password",
        "kind": "ace",
        "match": {"right_contains": ["FORCE_CHANGE_PASSWORD", "USER_FORCE_PASSWORD"]},
        "severity": 4,
        "label": "ForceChangePassword",
        "description": "Can reset the target user's password without knowing the current one.",
    },
    {
        "id": "generic-read",
        "kind": "ace",
        "match": {"right_contains": ["GENERIC_READ", "READ_PROPERTY", "READ"]},
        "severity": 1,
        "label": "GenericRead",
        "description": "Can read properties on the target object.",
    },
]


def _normalize_rights(value: Any) -> set[str]:
    if isinstance(value, (list, tuple, set)):
        items = value
    else:
        items = [value]
    out: set[str] = set()
    for item in items:
        if item is None:
            continue
        for part in str(item).replace(",", " ").split():
            out.add(part.upper().replace("-", "_"))
    return out


@dataclass
class Edge:
    source: str
    target: str
    kind: str
    label: str
    severity: int
    description: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "source": self.source,
            "target": self.target,
            "kind": self.kind,
            "label": self.label,
            "severity": self.severity,
            "description": self.description,
        }


class ADGraph:
    """Directed graph of AD relationships and ACL-derived reachability."""

    def __init__(self, objects: list[ADObject] | list[dict[str, Any]]):
        self.objects: dict[str, ADObject] = {}
        for item in objects:
            obj = item if isinstance(item, ADObject) else ADObject.from_dict(item)
            self.objects[obj.dn] = obj
        self._adj: dict[str, list[Edge]] = {}
        self._build()

    # --- resolution helpers -------------------------------------------------
    def resolve(self, identifier: str) -> str | None:
        """Resolve a DN, sAMAccountName, UPN, name or SID to a canonical DN."""
        if not identifier:
            return None
        if identifier in self.objects:
            return identifier
        needle = identifier.lower()
        # strip domain prefix user@domain or DOMAIN\user
        if "\\" in needle:
            needle = needle.split("\\", 1)[1]
        if "@" in needle:
            needle = needle.split("@", 1)[0]
        for dn, obj in self.objects.items():
            if obj.sam and obj.sam.lower() == needle:
                return dn
            if obj.name and obj.name.lower() == needle:
                return dn
            if obj.sid and obj.sid.lower() == needle:
                return dn
        # partial DN match (e.g. CN=Domain Admins)
        for dn in self.objects:
            if needle in dn.lower():
                return dn
        return None

    def _trustee_matches(self, trustee: str, obj: ADObject) -> bool:
        if not trustee:
            return False
        t = trustee.lower()
        if obj.sid and t == obj.sid.lower():
            return True
        if obj.sam and t == obj.sam.lower():
            return True
        if obj.name and t == obj.name.lower():
            return True
        if t in obj.dn.lower():
            return True
        return False

    def _add_edge(self, edge: Edge) -> None:
        if edge.source == edge.target:
            return
        bucket = self._adj.setdefault(edge.source, [])
        if any(e.target == edge.target and e.kind == edge.kind for e in bucket):
            return
        bucket.append(edge)

    def _build(self) -> None:
        # Group membership: member -> group (bottom-up reachability).
        for obj in self.objects.values():
            if obj.kind == "group":
                for member in obj.members:
                    target = self.resolve(member)
                    if target:
                        self._add_edge(
                            Edge(target, obj.dn, "member", "MemberOf", 1,
                                 f"{obj.label()} contains {self.objects[target].label()}.")
                        )

        # ACL edges: every object's ACEs grant rights to a trustee.
        for target_obj in self.objects.values():
            for ace in target_obj.aces:
                trustee = ace.get("trustee") or ace.get("sid") or ace.get("trustee_sid") or ""
                rights = _normalize_rights(
                    ace.get("right")
                    or ace.get("rights")
                    or ace.get("access")
                    or ace.get("access_mask")
                    or ""
                )
                if not trustee or not rights:
                    continue
                source_obj = self._find_object_by_identifier(trustee)
                if source_obj is None:
                    continue
                for rule in EDGE_RULES:
                    if rule["kind"] != "ace":
                        continue
                    needles = [n.upper().replace("-", "_") for n in rule["match"]["right_contains"]]
                    if any(any(n in r for r in rights) for n in needles):
                        self._add_edge(
                            Edge(
                                source_obj.dn,
                                target_obj.dn,
                                rule["id"],
                                rule["label"],
                                int(rule["severity"]),
                                f"{source_obj.label()} -> {target_obj.label()}: {rule['description']}",
                            )
                        )

        # Explicit delegation metadata.
        for obj in self.objects.values():
            for target_dn in obj.allows_to_delegate_to:
                target = self.resolve(target_dn)
                if not target:
                    target = self._resolve_delegation_spn(target_dn)
                if not target:
                    continue
                self._add_edge(
                    Edge(
                        obj.dn,
                        target,
                        "delegation",
                        "AllowedToDelegateTo",
                        4,
                        f"{obj.label()} can delegate to {self.objects[target].label()}.",
                    )
                )
            for target_dn in obj.delegates_to:
                target = self.resolve(target_dn)
                if not target:
                    continue
                self._add_edge(
                    Edge(
                        target,
                        obj.dn,
                        "delegation",
                        "DelegatesTo",
                        3,
                        f"{self.objects[target].label()} is delegated to {obj.label()}.",
                    )
                )

    def _resolve_delegation_spn(self, spn: str) -> str | None:
        """Resolve an SPN such as ``cifs/dc01.lab.local`` to an object DN."""
        value = spn.strip().lower()
        for obj in self.objects.values():
            for candidate in obj.service_principal_names:
                if candidate.strip().lower() == value:
                    return obj.dn
        host = value.split("/", 1)[1].split(":", 1)[0] if "/" in value else value
        short = host.split(".", 1)[0]
        for obj in self.objects.values():
            for field in (obj.sam.lower().rstrip("$"), obj.name.lower()):
                if field and field == short:
                    return obj.dn
        return None

    def _find_object_by_identifier(self, identifier: str) -> ADObject | None:
        needle = identifier.lower().strip()
        for obj in self.objects.values():
            if obj.sid and needle == obj.sid.lower():
                return obj
            if obj.sam and needle == obj.sam.lower():
                return obj
            if obj.name and needle == obj.name.lower():
                return obj
            if needle in obj.dn.lower():
                return obj
        return None

    # --- queries ------------------------------------------------------------
    def is_high_value(self, obj: ADObject) -> tuple[bool, str]:
        sam = obj.sam.lower()
        name = obj.name.lower()
        if obj.admin_count:
            return True, "adminCount=1"
        if sam in {"administrator", "krbtgt"} or name in {"administrator", "krbtgt"}:
            return True, "built-in privileged account"
        if obj.kind == "group" and any(
            marker in sam for marker in ("domain admins", "enterprise admins", "schema admins",
                                         "administrators", "account operators", "backup operators",
                                         "server operators", "print operators")
        ):
            return True, "privileged group"
        if "domain admins" in name or "enterprise admins" in name:
            return True, "privileged group"
        return False, ""

    def edges_from(self, identifier: str) -> list[Edge]:
        dn = self.resolve(identifier)
        if not dn:
            return []
        return list(self._adj.get(dn, []))

    def paths(self, start: str, max_depth: int = 6, max_paths: int = 200) -> list[list[Edge]]:
        """Enumerate shortest-first reachable paths from a starting object."""
        start_dn = self.resolve(start)
        if not start_dn:
            return []
        results: list[list[Edge]] = []
        queue: deque[tuple[str, list[Edge], tuple[str, ...]]] = deque([(start_dn, [], (start_dn,))])
        while queue and len(results) < max_paths:
            node, path, visited = queue.popleft()
            if len(path) >= max_depth:
                continue
            for edge in self._adj.get(node, []):
                if edge.target in visited:
                    continue
                next_path = path + [edge]
                results.append(next_path)
                queue.append((edge.target, next_path, visited + (edge.target,)))
        results.sort(key=lambda p: (len(p), -sum(e.severity for e in p)))
        return results

    def paths_to_high_value(
        self, start: str, max_depth: int = 6, max_paths: int = 100
    ) -> list[list[Edge]]:
        start_dn = self.resolve(start)
        if not start_dn:
            return []
        queue: deque[tuple[str, list[Edge], tuple[str, ...], int]] = deque([(start_dn, [], (start_dn,), 0)])
        found: list[list[Edge]] = []
        while queue and len(found) < max_paths:
            node, path, visited, depth = queue.popleft()
            if depth >= max_depth:
                continue
            for edge in self._adj.get(node, []):
                if edge.target in visited:
                    continue
                next_path = path + [edge]
                target_obj = self.objects[edge.target]
                hv, _reason = self.is_high_value(target_obj)
                if hv:
                    found.append(next_path)
                    continue
                queue.append((edge.target, next_path, visited + (edge.target,), depth + 1))
        found.sort(key=lambda p: (len(p), -sum(e.severity for e in p)))
        return found

    def high_value_objects(self) -> list[ADObject]:
        return [obj for obj in self.objects.values() if self.is_high_value(obj)[0]]

    def dangling_references(self) -> list[dict[str, str]]:
        out: list[dict[str, str]] = []
        for obj in self.objects.values():
            for member in obj.members:
                if self.resolve(member) is None:
                    out.append({"source": obj.dn, "reference": member, "field": "member"})
            for parent in obj.member_of:
                if self.resolve(parent) is None:
                    out.append({"source": obj.dn, "reference": parent, "field": "memberOf"})
        return out

    def export_bloodhound(self) -> list[dict[str, Any]]:
        """Export graph data as a minimal BloodHound-compatible JSON list."""
        nodes = []
        for obj in self.objects.values():
            props: dict[str, Any] = {
                "name": obj.sam or obj.name,
                "displayname": obj.name,
                "description": obj.description,
                "enabled": obj.enabled,
                "admincount": obj.admin_count,
                "domain": obj.domain.upper() if obj.domain else "",
                "distinguishedname": obj.dn,
            }
            ha, _ = self.is_high_value(obj)
            if ha:
                props["highvalue"] = True
            nodes.append(
                {
                    "ObjectIdentifier": obj.sid or obj.dn,
                    "ObjectType": obj.kind.capitalize() if obj.kind != "gpo" else "GPO",
                    "Properties": props,
                    "ACLs": obj.aces,
                    "Members": obj.members,
                    "MemberOf": obj.member_of,
                }
            )
        return nodes
