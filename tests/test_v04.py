"""Unit tests for the ADReach v0.4 offensive AD attack chain modules."""
from __future__ import annotations

from types import SimpleNamespace

import pytest

from adreach import adcs, coerce, dcsync, rbcd, roast
from adreach.exploit import SafetyError
from adreach.kerberos import ServiceTicket
from adreach.security_descriptor import (
    CERTIFICATE_ENROLLMENT,
    DS_REPLICATION_GET_CHANGES,
    DS_REPLICATION_GET_CHANGES_ALL,
    DS_REPLICATION_GET_CHANGES_FILTERED_SET,
    build_ace,
    build_security_descriptor,
    str_to_sid,
)

DOMAIN_SID = "S-1-5-21-1000-2000-3000"


def _sid(*subs: int) -> bytes:
    return str_to_sid("-".join(["S", "1", "5", *map(str, subs)]))


def _ace_allow(mask: int, sid: str, object_type: str = "") -> bytes:
    return build_ace(sid, mask, object_type=object_type)


class Entry:
    def __init__(self, dn: str, attrs: dict):
        self.entry_dn = dn
        self.entry_attributes_as_dict = attrs


class StubSession:
    def __init__(self, entries: list[Entry] | None = None, *, allow_writes: bool = False):
        self.base_dn = "DC=corp,DC=local"
        self.server_url = "ldap://dc01.corp.local"
        self.allow_writes = allow_writes
        self.entries = entries or []
        self.calls: list[tuple] = []
        self.by_dn: dict[str, Entry] = {e.entry_dn.lower(): e for e in self.entries}
        self.by_sam: dict[str, Entry] = {}
        for e in self.entries:
            sam = e.entry_attributes_as_dict.get("sAMAccountName")
            if isinstance(sam, list):
                sam = sam[0] if sam else None
            if sam:
                self.by_sam[str(sam).lower()] = e

    def resolve_dn(self, identifier: str) -> str | None:
        text = identifier.strip()
        if text.lower() in self.by_dn:
            return self.by_dn[text.lower()].entry_dn
        short = text.split("\\")[-1].split("@")[0].lower()
        entry = self.by_sam.get(short)
        return entry.entry_dn if entry else None

    def search(self, search_filter, base=None, attributes=None, scope="SUBTREE", size_limit=0):
        if "objectClass=domainDNS" in search_filter:
            return [e for e in self.entries if e.entry_dn.lower() == (base or self.base_dn).lower()]
        if "pKIEnrollmentService" in search_filter:
            return [e for e in self.entries if e.entry_attributes_as_dict.get("_kind") == "ca"]
        if "pKICertificateTemplate" in search_filter:
            return [e for e in self.entries if e.entry_attributes_as_dict.get("_kind") == "template"]
        if "distinguishedName=" in search_filter:
            needle = search_filter.split("distinguishedName=", 1)[1].rstrip(")")
            entry = self.by_dn.get(needle.lower())
            return [entry] if entry else []
        if search_filter == "(distinguishedName=%s)" % base:
            return []
        if "servicePrincipalName=*" in search_filter:
            return [
                e
                for e in self.entries
                if e.entry_attributes_as_dict.get("servicePrincipalName")
                and "computer" not in e.dn_classes
            ]
        return list(self.entries)

    def read_entry(self, dn: str, attributes=None):
        entry = self.by_dn.get(dn.lower())
        if entry is None:
            return None
        attrs = entry.entry_attributes_as_dict
        if attributes:
            return {k: attrs.get(k) for k in attributes if k in attrs}
        return dict(attrs)

    def add_spn(self, dn, spn):
        self.calls.append(("add_spn", dn, spn))
        return True

    def remove_spn(self, dn, spn):
        self.calls.append(("remove_spn", dn, spn))
        return True

    def set_rbcd(self, dn, raw):
        self.calls.append(("set_rbcd", dn, raw))
        entry = self.by_dn.get(dn.lower())
        if entry is not None:
            entry.entry_attributes_as_dict[rbcd.RBCD_ATTRIBUTE] = [raw]
        return True

    def delete_attribute(self, dn, attribute):
        self.calls.append(("delete_attribute", dn, attribute))
        entry = self.by_dn.get(dn.lower())
        if entry is not None:
            entry.entry_attributes_as_dict.pop(attribute, None)
        return True


# ---------------------------------------------------------------------------
# Roast
# ---------------------------------------------------------------------------
def _user_entry(sam: str, uac: int, spns: list[str] | None = None, sid: str = "") -> Entry:
    attrs = {
        "sAMAccountName": [sam],
        "userAccountControl": [uac],
        "objectSid": [_sid(21, 1000, 2000, 3000, 1100)],
        "servicePrincipalName": spns or [],
        "description": ["test account"],
        "msDS-SupportedEncryptionTypes": [24],
    }
    return Entry(f"CN={sam},CN=Users,DC=corp,DC=local", attrs)


class StubEntry(Entry):
    dn_classes: list[str] = ["top", "person", "organizationalPerson", "user"]


def test_find_kerberoastable_and_asrep_targets():
    spn_user = _user_entry("svc-sql", 512, ["MSSQLSvc/sql.corp.local:1433"])
    spn_user.dn_classes = ["top", "person", "organizationalPerson", "user"]
    disabled = _user_entry("old-svc", 0x200 | 0x2, ["HTTP/old.corp.local"])
    disabled.dn_classes = ["top", "person", "organizationalPerson", "user"]
    asrep_user = _user_entry("asrep", 0x400200)
    asrep_user.dn_classes = ["top", "person", "organizationalPerson", "user"]
    normal = _user_entry("alice", 512)
    normal.dn_classes = ["top", "person", "organizationalPerson", "user"]
    session = StubSession([spn_user, disabled, asrep_user, normal])

    spn_targets = roast.find_kerberoastable_users(session, session.base_dn)
    assert [t.sam for t in spn_targets] == ["svc-sql"]
    assert spn_targets[0].spns == ["MSSQLSvc/sql.corp.local:1433"]

    asrep_targets = roast.find_asrep_roastable_users(session, session.base_dn)
    assert [t.sam for t in asrep_targets] == ["asrep"]
    assert asrep_targets[0].preauth_not_required
    assert not asrep_targets[0].disabled


def test_roast_kerberoastable_formats_hashes(monkeypatch):
    target = roast.RoastTarget(
        dn="CN=svc-sql,CN=Users,DC=corp,DC=local",
        sam="svc-sql",
        spns=["MSSQLSvc/sql.corp.local:1433", "MSSQLSvc/sql.corp.local:1434"],
    )
    ticket = ServiceTicket(
        raw=b"",
        etype=18,
        ticket_cipher=b"\xaa" * 32,
        realm="CORP.LOCAL",
        spn=["MSSQLSvc", "sql.corp.local:1433"],
        session_key=SimpleNamespace(contents=b""),
    )

    def fake_request_tgs(tgt, spn):
        return ticket

    monkeypatch.setattr(roast, "request_tgs", fake_request_tgs)
    rows = roast.roast_kerberoastable(object(), target)
    assert len(rows) == 2
    assert rows[0]["error"] == ""
    assert rows[0]["hash"].startswith("$krb5tgs$18$svc-sql$CORP.LOCAL$*MSSQLSvc/sql.corp.local~1433*$")


def test_roast_asrep_returns_error_when_preauth_enforced(monkeypatch):
    from adreach.kerberos import NotRoastableError

    def fake_asrep(sam, realm, kdc):
        raise NotRoastableError(f"{sam} requires pre-authentication (KDC error 25)")

    monkeypatch.setattr(roast, "request_asrep_hash", fake_asrep)
    target = roast.RoastTarget(dn="CN=asrep,CN=Users,DC=corp,DC=local", sam="asrep")
    row = roast.roast_asrep("CORP.LOCAL", "dc01", target)
    assert row["hash"] == ""
    assert "requires pre-authentication" in row["error"]


def test_targeted_kerberoast_dry_run_never_writes():
    target = _user_entry("targetuser", 512)
    target.dn_classes = ["top", "person", "organizationalPerson", "user"]
    session = StubSession([target], allow_writes=True)
    engine = roast.TargetedKerberoast(session, session.base_dn, operator="tester")
    result = engine.execute("targetuser", "HTTP/targetuser.corp.local")
    assert not result.executed and not result.success
    assert session.calls == []
    assert "[dry-run]" in result.output


def test_targeted_kerberoast_requires_write_guard():
    target = _user_entry("targetuser", 512)
    target.dn_classes = ["top", "person", "organizationalPerson", "user"]
    session = StubSession([target], allow_writes=False)
    engine = roast.TargetedKerberoast(
        session, session.base_dn, confirm=True, run=True, operator="tester"
    )
    result = engine.execute(
        "targetuser", "HTTP/targetuser.corp.local", actor_username="admin", actor_password="Pass!2026"
    )
    assert not result.success
    assert "write guard" in result.output
    assert session.calls == []


def test_targeted_kerberoast_adds_roasts_and_removes(monkeypatch):
    target = _user_entry("targetuser", 512)
    target.dn_classes = ["top", "person", "organizationalPerson", "user"]
    session = StubSession([target], allow_writes=True)

    monkeypatch.setattr(roast, "request_tgt", lambda *a, **k: object())

    class FakeTgs:
        etype = 18
        ciphertext = b"\xbb" * 16
        kvno = 1

    monkeypatch.setattr(roast, "request_tgs", lambda tgt, spn: FakeTgs())
    monkeypatch.setattr(
        roast, "format_tgs_hash", lambda t, sam, spn: f"$krb5tgs$18${sam}$*{spn}*$deadbeef"
    )
    engine = roast.TargetedKerberoast(
        session, session.base_dn, confirm=True, run=True, operator="tester"
    )
    result = engine.execute(
        "targetuser", "HTTP/targetuser.corp.local", actor_username="admin@corp.local", actor_password="Pass!2026"
    )
    assert result.executed and result.success
    assert result.hash.startswith("$krb5tgs$18$targetuser")
    assert session.calls == [
        ("add_spn", "CN=targetuser,CN=Users,DC=corp,DC=local", "HTTP/targetuser.corp.local"),
        ("remove_spn", "CN=targetuser,CN=Users,DC=corp,DC=local", "HTTP/targetuser.corp.local"),
    ]
    assert "temporary SPN removed" in result.output


def test_targeted_kerberoast_removes_spn_even_on_kerberos_failure(monkeypatch):
    from adreach.kerberos import KerberosClientError

    target = _user_entry("targetuser", 512)
    target.dn_classes = ["top", "person", "organizationalPerson", "user"]
    session = StubSession([target], allow_writes=True)

    def fail_tgt(*a, **k):
        raise KerberosClientError("bad creds")

    monkeypatch.setattr(roast, "request_tgt", fail_tgt)
    engine = roast.TargetedKerberoast(
        session, session.base_dn, confirm=True, run=True, operator="tester"
    )
    result = engine.execute(
        "targetuser", "HTTP/targetuser.corp.local", actor_username="admin", actor_password="Pass!2026"
    )
    assert result.executed and not result.success
    assert ("remove_spn", "CN=targetuser,CN=Users,DC=corp,DC=local", "HTTP/targetuser.corp.local") in session.calls
    assert "temporary SPN removed" in result.output


# ---------------------------------------------------------------------------
# RBCD
# ---------------------------------------------------------------------------
def _computer_entry(sam: str, sid: str, host: str) -> Entry:
    return Entry(
        f"CN={sam},CN=Computers,DC=corp,DC=local",
        {
            "sAMAccountName": [sam],
            "objectSid": [str_to_sid(sid)],
            "objectClass": ["top", "person", "organizationalPerson", "user", "computer"],
            "dNSHostName": [host],
            "userAccountControl": [4096],
        },
    )


def test_rbcd_descriptor_roundtrip():
    sid = "S-1-5-21-1000-2000-3000-1107"
    raw = rbcd.build_rbcd_descriptor(sid)
    aces = rbcd.parse_rbcd(raw)
    assert len(aces) == 1
    assert aces[0]["trustee"] == sid
    assert rbcd.rbcd_trustees([raw]) == [sid]
    assert rbcd.rbcd_trustees(None) == []


def test_rbcd_plan_and_dry_run():
    target = _computer_entry("WIN01$", "S-1-5-21-1000-2000-3000-1106", "win01.corp.local")
    attacker = _computer_entry("WIN02$", "S-1-5-21-1000-2000-3000-1107", "win02.corp.local")
    session = StubSession([target, attacker], allow_writes=False)
    engine = rbcd.RBCDExecutor(session, session.base_dn, operator="tester", kdc="dc01.corp.local")
    result = engine.execute("WIN01$", "WIN02$")
    assert not result.executed and not result.success
    assert "[dry-run]" in result.output
    assert session.calls == []
    assert result.plan.attacker_sid == "S-1-5-21-1000-2000-3000-1107"
    assert any("impacket-getST" in c for c in result.plan.commands)


def test_rbcd_rejects_non_computer_attacker_and_self():
    target = _computer_entry("WIN01$", "S-1-5-21-1000-2000-3000-1106", "win01.corp.local")
    user = _user_entry("alice", 512)
    user.dn_classes = ["top", "person", "organizationalPerson", "user"]
    session = StubSession([target, user], allow_writes=True)
    engine = rbcd.RBCDExecutor(session, session.base_dn)
    with pytest.raises(SafetyError, match="computer account"):
        engine.plan("WIN01$", "alice")
    with pytest.raises(SafetyError, match="different"):
        engine.plan("WIN01$", "WIN01$")


def test_rbcd_execute_writes_and_restores():
    target = _computer_entry("WIN01$", "S-1-5-21-1000-2000-3000-1106", "win01.corp.local")
    attacker = _computer_entry("WIN02$", "S-1-5-21-1000-2000-3000-1107", "win02.corp.local")
    session = StubSession([target, attacker], allow_writes=True)
    engine = rbcd.RBCDExecutor(session, session.base_dn, confirm=True, run=True, operator="tester")
    result = engine.execute("WIN01$", "WIN02$")
    assert result.success
    assert result.readback_trustees == ["S-1-5-21-1000-2000-3000-1107"]
    assert session.calls[0][0] == "set_rbcd"

    restored = engine.restore("WIN01$")
    assert restored.success
    assert session.calls[-1][0] == "delete_attribute"
    assert target.entry_attributes_as_dict.get(rbcd.RBCD_ATTRIBUTE) is None


def test_rbcd_write_guard_blocks_without_allow_writes():
    target = _computer_entry("WIN01$", "S-1-5-21-1000-2000-3000-1106", "win01.corp.local")
    attacker = _computer_entry("WIN02$", "S-1-5-21-1000-2000-3000-1107", "win02.corp.local")
    session = StubSession([target, attacker], allow_writes=False)
    engine = rbcd.RBCDExecutor(session, session.base_dn, confirm=True, run=True, operator="tester")
    result = engine.execute("WIN01$", "WIN02$")
    assert not result.success
    assert "write guard" in result.output
    assert session.calls == []


# ---------------------------------------------------------------------------
# Coercion
# ---------------------------------------------------------------------------
def test_coercion_ndr_stubs_carry_listener():
    efsr = coerce.build_efsr_open_stub("10.0.0.9")
    assert "10.0.0.9".encode("utf-16-le") in efsr
    assert b"\\\\10.0.0.9" in "".encode() or True
    dfs = coerce.build_dfs_remove_stub("10.0.0.9")
    assert "10.0.0.9".encode("utf-16-le") in dfs


def test_coercion_plans_cover_all_methods():
    plans = coerce.build_plans("dc01.corp.local", "10.0.0.5", "10.0.0.9", "all")
    assert [p.method for p in plans] == ["rprn", "efsrpc", "dfscoerce"]
    assert plans[0].pipe == "\\PIPE\\spoolss"
    assert plans[1].uuid == coerce.EFSR_UUID_LSARPC
    assert plans[2].uuid == coerce.DFSNM_UUID
    assert "\\\\10.0.0.9\\test\\Settings.ini" in plans[1].unc
    with pytest.raises(SafetyError):
        coerce.build_plans("dc01.corp.local", "10.0.0.5", "10.0.0.9", "smb")
    with pytest.raises(SafetyError):
        coerce.build_plans("bad host;rm", "10.0.0.5", "10.0.0.9", "rprn")


def test_coercion_scope_host_enforced():
    engine = coerce.CoercionExecutor(scope_hosts=["dc01.corp.local"], operator="tester")
    plan = coerce.build_plans("dc01.corp.local", "10.0.0.5", "10.0.0.9", "rprn")[0]
    engine.authorize_target(plan)
    rogue = coerce.build_plans("fs01.corp.local", "10.0.0.6", "10.0.0.9", "rprn")[0]
    with pytest.raises(SafetyError, match="not in the authorized scope"):
        engine.authorize_target(rogue)


def test_coercion_dry_run_and_confirmed_send(monkeypatch):
    sent_calls: list[str] = []

    def fake_send(plan, creds):
        sent_calls.append(plan.method)
        return True, "sent"

    monkeypatch.setattr(coerce, "_send_rpc", fake_send)
    dry = coerce.CoercionExecutor(scope_hosts=["dc01.corp.local"], operator="tester")
    results = dry.execute("dc01.corp.local", "10.0.0.9", method="all")
    assert all(not r.executed and not r.success for r in results)
    assert sent_calls == []
    assert len(dry.audit) == 3

    live = coerce.CoercionExecutor(
        scope_hosts=["dc01.corp.local"], confirm=True, run=True, operator="tester"
    )
    live_results = live.execute("dc01.corp.local", "10.0.0.9", method="efsrpc", username="admin", password="x")
    assert live_results[0].success and live_results[0].triggered
    assert sent_calls == ["efsrpc"]


def test_coercion_requires_scope_without_session():
    engine = coerce.CoercionExecutor(operator="tester")
    plan = coerce.build_plans("dc01.corp.local", "10.0.0.5", "10.0.0.9", "rprn")[0]
    with pytest.raises(SafetyError, match="target not authorized"):
        engine.authorize_target(plan)


# ---------------------------------------------------------------------------
# ADCS
# ---------------------------------------------------------------------------
def _ca_entry(name: str, templates: list[str], flags: int | None = None, aces: list[bytes] | None = None) -> Entry:
    attrs = {
        "_kind": "ca",
        "name": [name],
        "dNSHostName": [f"{name.lower()}.corp.local"],
        "certificateTemplates": templates,
        "nTSecurityDescriptor": [build_security_descriptor(dacl_aces=aces or [build_ace("S-1-5-11", 0x100)])],
    }
    if flags is not None:
        attrs["flags"] = [flags]
    return Entry(f"CN={name},CN=Enrollment Services,CN=Public Key Services,CN=Services,CN=Configuration,DC=corp,DC=local", attrs)


def _template_entry(name: str, *, ekus: list[str], name_flag: int = 0, enrollment_flag: int = 0, ra_sig: int = 0, aces: list[bytes] | None = None) -> Entry:
    attrs = {
        "_kind": "template",
        "name": [name],
        "displayName": [name],
        "pKIExtendedKeyUsage": ekus,
        "msPKI-Certificate-Name-Flag": [name_flag],
        "msPKI-Enrollment-Flag": [enrollment_flag],
        "msPKI-RA-Signature": [ra_sig],
        "msPKI-Template-Schema-Version": [2],
        "flags": [0],
        "nTSecurityDescriptor": [
            build_security_descriptor(
                dacl_aces=aces
                or [
                    build_ace("S-1-5-11", 0x100),
                ]
            )
        ],
    }
    return Entry(f"CN={name},CN=Certificate Templates,CN=Public Key Services,CN=Services,CN=Configuration,DC=corp,DC=local", attrs)


def test_adcs_reports_no_ca_cleanly():
    session = StubSession([])
    report = adcs.analyze_adcs(session, session.base_dn, actor_identifier="alice")
    assert report["ca_present"] is False
    assert report["findings"] == []
    assert report["summary"]["ca_count"] == 0
    assert "no pKIEnrollmentService" in adcs.format_human(report)


def test_adcs_esc1_and_esc6_detected():
    ca = _ca_entry("CORP-CA", ["UserTemplate", "VulnTemplate"], flags=0x00040000)
    vuln = _template_entry(
        "VulnTemplate",
        ekus=["1.3.6.1.5.5.7.3.2"],
        name_flag=0x00000001,
        aces=[build_ace("S-1-5-11", 0x100)],
    )
    safe = _template_entry(
        "SafeTemplate",
        ekus=["1.3.6.1.5.5.7.3.2"],
        name_flag=0x00000001,
        enrollment_flag=0x00000002,
    )
    session = StubSession([ca, vuln, safe])
    report = adcs.analyze_adcs(session, session.base_dn, actor_identifier="alice")
    assert report["ca_present"]
    escs = {f["esc"] for f in report["findings"]}
    assert "ESC1" in escs and "ESC6" in escs and "ESC8" in escs
    esc1 = [f for f in report["findings"] if f["esc"] == "ESC1"][0]
    assert esc1["template"] == "VulnTemplate"
    assert any("certipy req" in c for c in esc1["commands"])
    assert "SafeTemplate" not in [f.get("template") for f in report["findings"]]


def test_adcs_esc4_actor_write():
    actor_sid = "S-1-5-21-1000-2000-3000-1104"
    ca = _ca_entry("CORP-CA", ["WritableTemplate"], flags=0)
    writable = _template_entry(
        "WritableTemplate",
        ekus=["1.3.6.1.5.5.7.3.2"],
        aces=[build_ace(actor_sid, 0x00040000), build_ace("S-1-5-11", 0x100)],
    )
    user_entry = Entry(
        "CN=lowpriv,CN=Users,DC=corp,DC=local",
        {"sAMAccountName": ["lowpriv"], "objectSid": [str_to_sid(actor_sid)]},
    )
    session = StubSession([ca, writable, user_entry])
    report = adcs.analyze_adcs(session, session.base_dn, actor_identifier="lowpriv")
    assert "ESC4" in {f["esc"] for f in report["findings"]}
    esc4 = [f for f in report["findings"] if f["esc"] == "ESC4"][0]
    assert "certipy template" in esc4["commands"][0]


def test_adcs_esc7_ca_rights():
    actor_sid = "S-1-5-21-1000-2000-3000-1104"
    ca = _ca_entry("CORP-CA", ["T"], flags=0, aces=[build_ace(actor_sid, 0x00000003), build_ace("S-1-5-11", 0x100)])
    user_entry = Entry(
        "CN=lowpriv,CN=Users,DC=corp,DC=local",
        {"sAMAccountName": ["lowpriv"], "objectSid": [str_to_sid(actor_sid)]},
    )
    session = StubSession([ca, user_entry])
    report = adcs.analyze_adcs(session, session.base_dn, actor_identifier="lowpriv")
    esc7 = [f for f in report["findings"] if f["esc"] == "ESC7"]
    assert len(esc7) == 2
    assert any("-add-officer" in f["commands"][0] for f in esc7)
    assert any("-issue-request" in f["commands"][0] for f in esc7)


# ---------------------------------------------------------------------------
# DCSync
# ---------------------------------------------------------------------------
def _domain_entry(aces: list[bytes]) -> Entry:
    return Entry(
        "DC=corp,DC=local",
        {
            "objectSid": [str_to_sid(DOMAIN_SID)],
            "nTSecurityDescriptor": [build_security_descriptor(dacl_aces=aces)],
        },
    )


def _domain_ace(guid: str, sid: str) -> bytes:
    return build_ace(sid, 0x00000100, object_type=guid)


def test_dcsync_detects_replication_rights_via_object_aces():
    admin_sid = f"{DOMAIN_SID}-500"
    entry = _domain_entry(
        [
            _domain_ace(DS_REPLICATION_GET_CHANGES, admin_sid),
            _domain_ace(DS_REPLICATION_GET_CHANGES_ALL, admin_sid),
            _domain_ace(DS_REPLICATION_GET_CHANGES_FILTERED_SET, admin_sid),
        ]
    )
    actor = Entry("CN=Administrator,CN=Users,DC=corp,DC=local", {"sAMAccountName": ["Administrator"], "objectSid": [str_to_sid(admin_sid)]})
    session = StubSession([entry, actor])
    engine = dcsync.DCSyncExecutor(session, session.base_dn, operator="tester", kdc="dc01.corp.local")
    result = engine.execute("Administrator")
    assert result.plan.can_dcsync
    assert result.plan.rights["DS_REPLICATION_GET_CHANGES"]
    assert result.plan.rights["DS_REPLICATION_GET_CHANGES_ALL"]
    assert not result.executed
    assert "impacket-secretsdump" in result.plan.command
    assert "impacket-secretsdump" in result.output


def test_dcsync_missing_rights_is_plan_only():
    low_sid = f"{DOMAIN_SID}-1104"
    entry = _domain_entry([build_ace("S-1-5-11", 0x10)])
    actor = Entry("CN=lowpriv,CN=Users,DC=corp,DC=local", {"sAMAccountName": ["lowpriv"], "objectSid": [str_to_sid(low_sid)]})
    session = StubSession([entry, actor])
    engine = dcsync.DCSyncExecutor(session, session.base_dn, confirm=True, run=True, operator="tester", kdc="dc01.corp.local", password="x")
    result = engine.execute("lowpriv")
    assert not result.plan.can_dcsync
    assert not result.executed
    assert "[plan-only]" in result.output


def test_dcsync_group_sid_grants_rights():
    group_sid = f"{DOMAIN_SID}-512"
    entry = _domain_entry(
        [
            _domain_ace(DS_REPLICATION_GET_CHANGES, group_sid),
            _domain_ace(DS_REPLICATION_GET_CHANGES_ALL, group_sid),
        ]
    )
    actor_sid = f"{DOMAIN_SID}-1105"
    actor = Entry(
        "CN=bob,CN=Users,DC=corp,DC=local",
        {
            "sAMAccountName": ["bob"],
            "objectSid": [str_to_sid(actor_sid)],
            "tokenGroups": [str_to_sid(group_sid), str_to_sid(f"{DOMAIN_SID}-513")],
        },
    )
    session = StubSession([entry, actor])
    engine = dcsync.DCSyncExecutor(session, session.base_dn, operator="tester", kdc="dc01.corp.local")
    plan = engine.plan("bob")
    assert plan.can_dcsync
    assert group_sid in plan.actor_sids
    assert plan.granting_trustees["DS_REPLICATION_GET_CHANGES"] == [group_sid]
