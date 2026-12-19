"""ADCS (Active Directory Certificate Services) enumeration and ESC1–ESC8 audit.

Read-only over LDAP: inspects ``pKIEnrollmentService`` (CA) objects and
``pKICertificateTemplate`` objects inside the authorized base DN, then maps
the collected flags, EKUs and ACLs onto the known ESC1–ESC8 abuse paths.

Each finding carries the exact ``certipy`` / ``impacket-ntlmrelayx`` command
that would exploit it. ADReach never requests a certificate itself; ticket
and certificate operations stay in the operator's hands.
"""
from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import Any

from .kerberos import normalize_kdc
from .ldap_session import LDAPSession
from .security_descriptor import (
    CERTIFICATE_ENROLLMENT,
    parse_security_descriptor,
    sid_to_str,
)

log = logging.getLogger("adreach.adcs")

CLIENT_AUTH_EKU = "1.3.6.1.5.5.7.3.2"
ANY_PURPOSE_EKU = "2.5.29.37.0"
CERT_REQ_AGENT_EKU = "1.3.6.1.4.1.311.20.2.1"
SMART_CARD_LOGON_EKU = "1.3.6.1.4.1.311.20.2.2"

CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT = 0x00000001
CT_FLAG_PEND_ALL_REQUESTS = 0x00000002
EDITF_ATTRIBUTESUBJECTALTNAME2 = 0x00040000
CA_MANAGE_CA = 0x00000001
CA_MANAGE_CERTIFICATES = 0x00000002

WELL_KNOWN_AUTHENTICATED_USERS = "S-1-5-11"
WELL_KNOWN_EVERYONE = "S-1-1-0"
WELL_KNOWN_DOMAIN_USERS_RID = "513"

# Access mask bits that allow modifying an object / template / CA ACL.
WRITE_MASK_BITS = (
    0x00040000  # WRITE_DACL
    | 0x00080000  # WRITE_OWNER
    | 0x40000000  # GENERIC_WRITE
    | 0x10000000  # GENERIC_ALL
    | 0x00000020  # WRITE_PROPERTY
)


def realm_from_base(base_dn: str) -> str:
    parts = [p.split("=", 1)[1] for p in base_dn.split(",") if p.strip().lower().startswith("dc=")]
    return ".".join(parts).upper() if parts else "DOMAIN.LOCAL"


def _raw_values(attrs: dict[str, Any], name: str) -> list[Any]:
    raw = attrs.get(name)
    if raw is None:
        return []
    if isinstance(raw, list):
        return raw
    return [raw]


def _strings(attrs: dict[str, Any], name: str) -> list[str]:
    out: list[str] = []
    for value in _raw_values(attrs, name):
        if isinstance(value, (bytes, bytearray)):
            out.append(bytes(value).decode("utf-8", "ignore"))
        else:
            out.append(str(value))
    return out


def _first_str(attrs: dict[str, Any], name: str, default: str = "") -> str:
    values = _strings(attrs, name)
    return values[0] if values else default


def _first_int(attrs: dict[str, Any], name: str, default: int = 0) -> int:
    values = _strings(attrs, name)
    if not values:
        return default
    try:
        return int(values[0])
    except (TypeError, ValueError):
        return default


def _first_bytes(attrs: dict[str, Any], name: str) -> bytes:
    values = _raw_values(attrs, name)
    if not values:
        return b""
    value = values[0]
    if isinstance(value, (bytes, bytearray)):
        return bytes(value)
    if isinstance(value, str):
        return value.encode("latin1", "ignore")
    return b""


def _parse_aces(raw: bytes) -> list[dict[str, Any]]:
    if not raw:
        return []
    try:
        return parse_security_descriptor(raw)
    except ValueError:
        return []


def _principal_can_enroll(aces: list[dict[str, Any]], trustee_sid: str) -> bool:
    for ace in aces:
        if ace.get("ace_type") != "allow" or ace.get("trustee") != trustee_sid:
            continue
        mask = int(ace.get("mask", 0))
        right = str(ace.get("right", ""))
        object_type = str(ace.get("object_type", "")).lower()
        if mask & 0x10000000:
            return True
        if "CERTIFICATE_ENROLLMENT" in right:
            return True
        if object_type == CERTIFICATE_ENROLLMENT.lower() and mask & 0x00000100:
            return True
        if (mask & 0x00000100) and not object_type and ("CONTROL_ACCESS" in right):
            return True
    return False


def _trustees_with_write(aces: list[dict[str, Any]]) -> list[str]:
    out: set[str] = set()
    for ace in aces:
        if ace.get("ace_type") != "allow":
            continue
        mask = int(ace.get("mask", 0))
        if mask & WRITE_MASK_BITS:
            out.add(str(ace.get("trustee", "")))
    return sorted(t for t in out if t)


@dataclass
class TemplateInfo:
    name: str
    dn: str
    display_name: str = ""
    ekus: list[str] = field(default_factory=list)
    name_flag: int = 0
    enrollment_flag: int = 0
    ra_signature: int = 0
    schema_version: int = 0
    flags: int = 0
    enrollment: dict[str, Any] = field(default_factory=dict)
    write_trustees: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "dn": self.dn,
            "display_name": self.display_name,
            "ekus": self.ekus,
            "msPKI-Certificate-Name-Flag": self.name_flag,
            "msPKI-Enrollment-Flag": self.enrollment_flag,
            "msPKI-RA-Signature": self.ra_signature,
            "msPKI-Template-Schema-Version": self.schema_version,
            "flags": self.flags,
            "enrollment": self.enrollment,
            "write_trustees": self.write_trustees,
        }


@dataclass
class CAInfo:
    name: str
    dn: str
    dns_hostname: str = ""
    templates: list[str] = field(default_factory=list)
    flags: int = 0
    flags_present: bool = False
    manage_ca_trustees: list[str] = field(default_factory=list)
    manage_certificates_trustees: list[str] = field(default_factory=list)
    write_trustees: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "dn": self.dn,
            "dns_hostname": self.dns_hostname,
            "certificate_templates": self.templates,
            "flags": self.flags,
            "flags_present": self.flags_present,
            "manage_ca_trustees": self.manage_ca_trustees,
            "manage_certificates_trustees": self.manage_certificates_trustees,
            "write_trustees": self.write_trustees,
        }


def _domain_sid(session: LDAPSession, base_dn: str) -> str:
    try:
        entries = session.search(
            "(objectClass=domainDNS)",
            base=base_dn,
            attributes=["objectSid"],
            scope="BASE",
            size_limit=1,
        )
    except Exception:
        return ""
    if not entries:
        return ""
    attrs = dict(entries[0].entry_attributes_as_dict or {})
    raw = _raw_values(attrs, "objectSid")
    if raw and isinstance(raw[0], (bytes, bytearray)):
        return sid_to_str(bytes(raw[0]))
    return str(raw[0]) if raw else ""


def _actor_dn(session: LDAPSession, actor_identifier: str) -> str:
    return session.resolve_dn(actor_identifier) or ""


def _resolve_actor_sid(session: LDAPSession, actor_identifier: str, actor_sid: str) -> tuple[str, str]:
    if actor_sid:
        return _actor_dn(session, actor_identifier) if actor_identifier else "", actor_sid
    if not actor_identifier:
        return "", ""
    dn = session.resolve_dn(actor_identifier)
    if not dn:
        return "", ""
    entry = session.read_entry(dn, ["objectSid"]) or {}
    raw = _raw_values(entry, "objectSid")
    if raw and isinstance(raw[0], (bytes, bytearray)):
        return dn, sid_to_str(bytes(raw[0]))
    return dn, str(raw[0]) if raw else ""


def _base_security_descriptor_aces(entry: Any) -> list[dict[str, Any]]:
    attrs = dict(getattr(entry, "entry_attributes_as_dict", {}) or {})
    return _parse_aces(_first_bytes(attrs, "nTSecurityDescriptor"))


def collect_cas(session: LDAPSession, base_dn: str) -> list[CAInfo]:
    entries = session.search(
        "(objectClass=pKIEnrollmentService)",
        base=base_dn,
        attributes=[
            "cn",
            "name",
            "dNSHostName",
            "certificateTemplates",
            "flags",
            "nTSecurityDescriptor",
        ],
    )
    cas: list[CAInfo] = []
    for entry in entries:
        attrs = dict(entry.entry_attributes_as_dict or {})
        name = _first_str(attrs, "name") or _first_str(attrs, "cn")
        aces = _parse_aces(_first_bytes(attrs, "nTSecurityDescriptor"))
        manage_ca = sorted(
            {
                str(a.get("trustee", ""))
                for a in aces
                if a.get("ace_type") == "allow" and int(a.get("mask", 0)) & CA_MANAGE_CA
            }
        )
        manage_cert = sorted(
            {
                str(a.get("trustee", ""))
                for a in aces
                if a.get("ace_type") == "allow" and int(a.get("mask", 0)) & CA_MANAGE_CERTIFICATES
            }
        )
        flags_raw = _strings(attrs, "flags")
        flags_present = bool(flags_raw)
        flags = _first_int(attrs, "flags", 0)
        cas.append(
            CAInfo(
                name=name,
                dn=str(getattr(entry, "entry_dn", "")),
                dns_hostname=_first_str(attrs, "dNSHostName"),
                templates=_strings(attrs, "certificateTemplates"),
                flags=flags,
                flags_present=flags_present,
                manage_ca_trustees=manage_ca,
                manage_certificates_trustees=manage_cert,
                write_trustees=_trustees_with_write(aces),
            )
        )
    cas.sort(key=lambda c: c.name.lower())
    return cas


def collect_templates(
    session: LDAPSession,
    base_dn: str,
    *,
    actor_sid: str = "",
    domain_sid: str = "",
) -> list[TemplateInfo]:
    entries = session.search(
        "(objectClass=pKICertificateTemplate)",
        base=base_dn,
        attributes=[
            "cn",
            "name",
            "displayName",
            "pKIExtendedKeyUsage",
            "msPKI-Certificate-Application-Policy",
            "msPKI-Certificate-Name-Flag",
            "msPKI-Enrollment-Flag",
            "msPKI-RA-Signature",
            "msPKI-Template-Schema-Version",
            "flags",
            "nTSecurityDescriptor",
        ],
    )
    domain_users_sid = f"{domain_sid}-{WELL_KNOWN_DOMAIN_USERS_RID}" if domain_sid else ""
    templates: list[TemplateInfo] = []
    for entry in entries:
        attrs = dict(entry.entry_attributes_as_dict or {})
        ekus = _strings(attrs, "pKIExtendedKeyUsage") + _strings(
            attrs, "msPKI-Certificate-Application-Policy"
        )
        # Preserve order, drop duplicates.
        ekus = list(dict.fromkeys(e.strip() for e in ekus if e.strip()))
        aces = _parse_aces(_first_bytes(attrs, "nTSecurityDescriptor"))
        enrollment: dict[str, Any] = {}
        if actor_sid:
            enrollment["actor"] = _principal_can_enroll(aces, actor_sid)
        enrollment["authenticated_users"] = _principal_can_enroll(
            aces, WELL_KNOWN_AUTHENTICATED_USERS
        )
        enrollment["domain_users"] = bool(domain_users_sid) and _principal_can_enroll(
            aces, domain_users_sid
        )
        enrollment["everyone"] = _principal_can_enroll(aces, WELL_KNOWN_EVERYONE)
        templates.append(
            TemplateInfo(
                name=_first_str(attrs, "name") or _first_str(attrs, "cn"),
                dn=str(getattr(entry, "entry_dn", "")),
                display_name=_first_str(attrs, "displayName"),
                ekus=ekus,
                name_flag=_first_int(attrs, "msPKI-Certificate-Name-Flag", 0),
                enrollment_flag=_first_int(attrs, "msPKI-Enrollment-Flag", 0),
                ra_signature=_first_int(attrs, "msPKI-RA-Signature", 0),
                schema_version=_first_int(attrs, "msPKI-Template-Schema-Version", 0),
                flags=_first_int(attrs, "flags", 0),
                enrollment=enrollment,
                write_trustees=_trustees_with_write(aces),
            )
        )
    templates.sort(key=lambda t: t.name.lower())
    return templates


def _can_enroll(info: TemplateInfo) -> bool:
    keys = ("actor", "authenticated_users", "domain_users", "everyone")
    return any(bool(info.enrollment.get(k)) for k in keys)


def _enroll_sources(info: TemplateInfo) -> list[str]:
    sources = []
    if info.enrollment.get("actor"):
        sources.append("actor")
    if info.enrollment.get("authenticated_users"):
        sources.append("Authenticated Users (S-1-5-11)")
    if info.enrollment.get("domain_users"):
        sources.append("Domain Users (RID 513)")
    if info.enrollment.get("everyone"):
        sources.append("Everyone (S-1-1-0)")
    return sources


def _client_auth_ok(ekus: list[str]) -> bool:
    return (not ekus) or CLIENT_AUTH_EKU in ekus or ANY_PURPOSE_EKU in ekus


def analyze_adcs(
    session: LDAPSession,
    base_dn: str,
    *,
    actor_identifier: str = "",
    actor_sid: str = "",
    realm: str = "",
    dc_ip: str = "",
) -> dict[str, Any]:
    """Run the read-only ADCS audit and return a report dict."""
    realm_upper = (realm or realm_from_base(base_dn)).upper()
    dc_host = dc_ip or normalize_kdc(getattr(session, "server_url", ""))
    _, resolved_sid = _resolve_actor_sid(session, actor_identifier, actor_sid)
    domain_sid = _domain_sid(session, base_dn)
    cas = collect_cas(session, base_dn)
    templates = collect_templates(
        session, base_dn, actor_sid=resolved_sid, domain_sid=domain_sid
    )

    user_part = actor_identifier or "<username>"
    dc_placeholder = dc_host or "<dc-ip>"
    findings: list[dict[str, Any]] = []

    def certipy_req(ca: str, template: str, *, upn: bool = True) -> str:
        base = (
            f"certipy req -u '{user_part}@{realm_upper}' -p '<password>' "
            f"-ca '{ca}' -template '{template}' -dc-ip '{dc_placeholder}'"
        )
        if upn:
            base += f" -upn 'administrator@{realm_upper}'"
        return base

    # Template-level ESC1–ESC4.
    for info in templates:
        can_enroll = _can_enroll(info)
        sources = _enroll_sources(info)
        esc1 = (
            bool(info.name_flag & CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT)
            and _client_auth_ok(info.ekus)
            and not bool(info.enrollment_flag & CT_FLAG_PEND_ALL_REQUESTS)
            and info.ra_signature == 0
            and can_enroll
        )
        ca_name = cas[0].name if cas else "<ca-name>"
        if esc1:
            findings.append(
                {
                    "esc": "ESC1",
                    "severity": "critical",
                    "template": info.name,
                    "ca": ca_name,
                    "reason": (
                        "enrollee supplies subject + client-auth EKU + enrollment, "
                        "no manager approval / RA signatures"
                    ),
                    "enrollable_by": sources,
                    "commands": [certipy_req(ca_name, info.name)],
                }
            )
        is_esc2 = (not info.ekus or ANY_PURPOSE_EKU in info.ekus) and can_enroll
        if is_esc2 and not esc1:
            findings.append(
                {
                    "esc": "ESC2",
                    "severity": "high",
                    "template": info.name,
                    "ca": ca_name,
                    "reason": "template has any-purpose EKU or no EKU restriction",
                    "enrollable_by": sources,
                    "commands": [certipy_req(ca_name, info.name)],
                }
            )
        if CERT_REQ_AGENT_EKU in info.ekus and can_enroll:
            on_behalf = [
                t.name
                for t in templates
                if t.name != info.name
                and _can_enroll(t)
                and _client_auth_ok(t.ekus)
                and not (t.name_flag & CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT)
            ]
            target_template = on_behalf[0] if on_behalf else "<on-behalf-template>"
            findings.append(
                {
                    "esc": "ESC3",
                    "severity": "high",
                    "template": info.name,
                    "ca": ca_name,
                    "reason": "Certificate Request Agent EKU (enrollment agent)",
                    "on_behalf_templates": on_behalf,
                    "enrollable_by": sources,
                    "commands": [
                        (
                            f"certipy req -u '{user_part}@{realm_upper}' -p '<password>' "
                            f"-ca '{ca_name}' -template '{info.name}' -dc-ip '{dc_placeholder}'"
                        ),
                        (
                            f"certipy req -u '{user_part}@{realm_upper}' -p '<password>' "
                            f"-ca '{ca_name}' -template '{target_template}' -pfx '<agent.pfx>' "
                            f"-on-behalf-of '{realm_upper}/administrator' -dc-ip '{dc_placeholder}'"
                        ),
                    ],
                }
            )
        # ESC4: template ACL grants write to the actor (or broad principals when no actor SID was given).
        actor_write = bool(resolved_sid) and resolved_sid in info.write_trustees
        broad_write = bool(
            set(info.write_trustees)
            & {WELL_KNOWN_AUTHENTICATED_USERS, WELL_KNOWN_EVERYONE}
            | ({f"{domain_sid}-{WELL_KNOWN_DOMAIN_USERS_RID}"} if domain_sid else set())
        )
        if actor_write or (not resolved_sid and broad_write):
            findings.append(
                {
                    "esc": "ESC4",
                    "severity": "high",
                    "template": info.name,
                    "ca": ca_name,
                    "reason": "writable template ACL (WriteDACL/WriteOwner/GenericWrite/WriteProperty)",
                    "write_trustees": info.write_trustees,
                    "commands": [
                        (
                            f"certipy template -u '{user_part}@{realm_upper}' -p '<password>' "
                            f"-template '{info.name}' -save-old -dc-ip '{dc_placeholder}'"
                        )
                    ],
                }
            )

    # CA-level ESC5–ESC8.
    for ca in cas:
        if ca.flags_present and ca.flags & EDITF_ATTRIBUTESUBJECTALTNAME2:
            client_template = next(
                (t.name for t in templates if _can_enroll(t) and _client_auth_ok(t.ekus)),
                "<client-auth-template>",
            )
            findings.append(
                {
                    "esc": "ESC6",
                    "severity": "critical",
                    "ca": ca.name,
                    "reason": "CA flag EDITF_ATTRIBUTESUBJECTALTNAME2 is set (SAN injection)",
                    "commands": [certipy_req(ca.name, client_template)],
                }
            )
        if resolved_sid and resolved_sid in ca.manage_ca_trustees:
            findings.append(
                {
                    "esc": "ESC7",
                    "severity": "high",
                    "ca": ca.name,
                    "reason": "actor has ManageCA (0x1) right on the CA object",
                    "trustee": resolved_sid,
                    "commands": [
                        (
                            f"certipy ca -u '{user_part}@{realm_upper}' -p '<password>' "
                            f"-ca '{ca.name}' -add-officer '{user_part}' -dc-ip '{dc_placeholder}'"
                        )
                    ],
                }
            )
        if resolved_sid and resolved_sid in ca.manage_certificates_trustees:
            findings.append(
                {
                    "esc": "ESC7",
                    "severity": "high",
                    "ca": ca.name,
                    "reason": "actor has ManageCertificates (0x2) right on the CA object",
                    "trustee": resolved_sid,
                    "commands": [
                        (
                            f"certipy ca -u '{user_part}@{realm_upper}' -p '<password>' "
                            f"-ca '{ca.name}' -issue-request <request-id> -dc-ip '{dc_placeholder}'"
                        )
                    ],
                }
            )
        if resolved_sid and resolved_sid in ca.write_trustees:
            findings.append(
                {
                    "esc": "ESC5",
                    "severity": "medium",
                    "ca": ca.name,
                    "reason": "actor has write rights over the CA / PKI object ACL",
                    "trustee": resolved_sid,
                    "commands": [
                        f"# ESC5: modify CA object {ca.dn} ACL / configuration as {user_part}"
                    ],
                }
            )
        ca_host = ca.dns_hostname or ca.name
        findings.append(
            {
                "esc": "ESC8",
                "severity": "medium",
                "ca": ca.name,
                "reason": (
                    "AD CS web enrollment endpoint available for NTLM relay to "
                    f"http://{ca_host}/certsrv/certfnsh.asp (requires coercion + relay)"
                ),
                "requires": ["coercion", "relay"],
                "commands": [
                    (
                        f"impacket-ntlmrelayx.py -t 'http://{ca_host}/certsrv/certfnsh.asp' "
                        "-smb2support --adcs --template '<template>'"
                    )
                ],
            }
        )

    order = {"ESC1": 1, "ESC6": 2, "ESC2": 3, "ESC3": 4, "ESC4": 5, "ESC5": 6, "ESC7": 7, "ESC8": 8}
    findings.sort(key=lambda f: (order.get(f["esc"], 99), f.get("template", f.get("ca", ""))))
    return {
        "realm": realm_upper,
        "base_dn": base_dn,
        "actor": actor_identifier,
        "actor_sid": resolved_sid,
        "domain_sid": domain_sid,
        "ca_present": bool(cas),
        "cas": [ca.to_dict() for ca in cas],
        "templates": [t.to_dict() for t in templates],
        "findings": findings,
        "summary": {
            "ca_count": len(cas),
            "template_count": len(templates),
            "finding_count": len(findings),
            "esc_found": sorted({f["esc"] for f in findings}, key=lambda x: order.get(x, 99)),
        },
    }


def format_human(report: dict[str, Any]) -> str:
    lines = [
        f"ADCS audit — realm {report.get('realm')} base {report.get('base_dn')}",
        f"actor: {report.get('actor') or '<unspecified>'} ({report.get('actor_sid') or 'no SID'})",
        f"domain SID: {report.get('domain_sid') or 'unknown'}",
        f"CAs: {report['summary']['ca_count']}  templates: {report['summary']['template_count']}  "
        f"findings: {report['summary']['finding_count']}",
    ]
    if not report.get("ca_present"):
        lines.append("no pKIEnrollmentService objects found inside the authorized base DN")
    for ca in report.get("cas", []):
        lines.append(
            f"  CA {ca['name']} host={ca.get('dns_hostname') or '-'} flags=0x{ca.get('flags', 0):x}"
        )
        if ca.get("certificate_templates"):
            lines.append(f"    templates: {', '.join(ca['certificate_templates'])}")
    for finding in report.get("findings", []):
        subject = finding.get("template") or finding.get("ca") or ""
        lines.append(f"[{finding['esc']}] {subject} ({finding['severity']}) — {finding['reason']}")
        if finding.get("enrollable_by"):
            lines.append(f"    enrollable by: {', '.join(finding['enrollable_by'])}")
        for cmd in finding.get("commands", []):
            lines.append(f"    $ {cmd}")
    if not report.get("findings"):
        lines.append("no ESC1–ESC8 findings")
    return "\n".join(lines)
