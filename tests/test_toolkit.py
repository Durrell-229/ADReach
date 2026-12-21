"""Tests for the unified CTF toolkit layer and BloodHound importer."""
from __future__ import annotations

import json
import zipfile
from pathlib import Path

import pytest

from adreach import toolkit
from adreach.bh_import import import_bloodhound, load_bloodhound, summarize
from adreach.cli import main
from adreach.graph import ADGraph
from adreach.report import find_paths

SAMPLE = Path(__file__).resolve().parent.parent / "examples" / "sample-domain.json"
DOMAIN_DN = "DC=corp,DC=local"
ALICE = "S-1-5-21-1-1001"
BACKUP_ADMIN = "S-1-5-21-1-1002"
HELPDESK = "S-1-5-21-1-2001"
BACKUP_OPS = "S-1-5-21-1-2002"
DC01 = "S-1-5-21-1-3001"


def _bh_files(unknown_ace: bool = True) -> dict[str, list[dict]]:
    aces = [
        {"PrincipalSID": HELPDESK, "PrincipalType": "Group",
         "RightName": "ForceChangePassword", "IsInherited": False},
    ]
    if unknown_ace:
        aces.append({"PrincipalSID": ALICE, "PrincipalType": "User",
                     "RightName": "DCSync", "IsInherited": False})
    return {
        "domains.json": [{
            "ObjectIdentifier": "S-1-5-21-1",
            "Properties": {"name": "CORP.LOCAL", "domain": "CORP.LOCAL",
                           "distinguishedname": DOMAIN_DN, "domainsid": "S-1-5-21-1"},
            "Aces": [],
        }],
        "users.json": [
            {"ObjectIdentifier": ALICE,
             "Properties": {"name": "ALICE@CORP.LOCAL", "samaccountname": "alice",
                            "distinguishedname": "CN=Alice,CN=Users,DC=corp,DC=local",
                            "domain": "CORP.LOCAL", "enabled": True,
                            "admincount": False, "description": "helpdesk user",
                            "serviceprincipalnames": [], "dontreqpreauth": False},
             "Aces": [], "AllowedToDelegate": []},
            {"ObjectIdentifier": BACKUP_ADMIN,
             "Properties": {"name": "BACKUPADMIN@CORP.LOCAL", "displayname": "Backup Admin",
                            "samaccountname": "backupadmin",
                            "distinguishedname": "CN=Backup Admin,CN=Users,DC=corp,DC=local",
                            "domain": "CORP.LOCAL", "enabled": True, "admincount": True,
                            "description": "tier0",
                            "serviceprincipalnames": ["cifs/files.corp.local"],
                            "allowedtodelegate": ["cifs/files.corp.local"]},
             "Aces": aces, "AllowedToDelegate": []},
        ],
        "groups.json": [
            {"ObjectIdentifier": HELPDESK,
             "Properties": {"name": "HELPDESK@CORP.LOCAL", "samaccountname": "Helpdesk",
                            "distinguishedname": "CN=Helpdesk,CN=Users,DC=corp,DC=local",
                            "domain": "CORP.LOCAL", "admincount": False},
             "Members": [{"ObjectIdentifier": ALICE, "ObjectType": "User"}], "Aces": []},
            {"ObjectIdentifier": BACKUP_OPS,
             "Properties": {"name": "BACKUP OPERATORS@CORP.LOCAL",
                            "samaccountname": "Backup Operators",
                            "distinguishedname": "CN=Backup Operators,CN=Users,DC=corp,DC=local",
                            "domain": "CORP.LOCAL", "admincount": True},
             "Members": [{"ObjectIdentifier": HELPDESK, "ObjectType": "Group"}], "Aces": []},
        ],
        "computers.json": [
            {"ObjectIdentifier": DC01,
             "Properties": {"name": "DC01.CORP.LOCAL", "samaccountname": "DC01$",
                            "distinguishedname": "CN=DC01,OU=Domain Controllers,DC=corp,DC=local",
                            "domain": "CORP.LOCAL", "enabled": True,
                            "unconstraineddelegation": True,
                            "allowedtodelegate": ["cifs/files.corp.local"]},
             "AllowedToDelegate": [], "AllowedToAct": [], "Aces": []},
        ],
        "ous.json": [{
            "ObjectIdentifier": "S-1-5-21-1-4001",
            "Properties": {"name": "Domain Controllers",
                           "distinguishedname": "OU=Domain Controllers,DC=corp,DC=local",
                           "domain": "CORP.LOCAL"},
            "Aces": [],
        }],
        "gpos.json": [{
            "ObjectIdentifier": "{ABC}",
            "Properties": {"name": "Default Domain Policy",
                           "distinguishedname": "CN={ABC},CN=Policies,CN=System,DC=corp,DC=local",
                           "domain": "CORP.LOCAL"},
            "Aces": [],
        }],
    }


@pytest.fixture()
def bh_zip(tmp_path: Path) -> Path:
    archive = tmp_path / "corp.zip"
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, payload in _bh_files().items():
            zf.writestr(f"20261221_{name}", json.dumps(payload))
    return archive


# ---------------------------------------------------------------------------
# toolkit
# ---------------------------------------------------------------------------

def test_render_command_hides_placeholder_password():
    argv = ["nxc", "smb", "10.10.10.10", "-u", "alice", "-p",
            toolkit.PASSWORD_PLACEHOLDER, "-d", "corp.local"]
    rendered = toolkit.render_command(argv)
    assert '"$ADREACH_PASSWORD"' in rendered
    assert toolkit.PASSWORD_PLACEHOLDER not in rendered
    composed = ["impacket-getuserspns", f"corp.local/alice:{toolkit.PASSWORD_PLACEHOLDER}"]
    assert toolkit.render_command(composed) == (
        'impacket-getuserspns corp.local/alice:"$ADREACH_PASSWORD"'
    )


def test_tool_catalog_detection_and_coverage():
    statuses = toolkit.detect_tools()
    assert len(statuses) == len(toolkit.TOOL_CATALOG) + len(toolkit.IMPacket_SCRIPTS)
    for key, status in statuses.items():
        assert status.key == key
        assert isinstance(status.available, bool)
        if status.available:
            assert status.path and status.source in ("venv", "system")
    payload = json.loads(toolkit.format_tools_json(statuses))
    assert len(payload["tools"]) == len(statuses)
    covered = {row["htb_tool"] for row in payload["coverage"]}
    for needle in ("BloodHound.py / SharpHound", "Impacket Toolkit", "Kerbrute",
                   "Responder / Pretender", "CrackMapExec / NetExec", "Certipy",
                   "PKINITtools", "Hashcat", "Evil-WinRM", "Rubeus", "Certify",
                   "PowerView", "Mimikatz", "PingCastle", "AzureHound"):
        assert needle in covered
    human = toolkit.format_tools_human(statuses)
    assert "ADReach toolkit" in human and "Couverture boîte à outils AD (HTB)" in human


def test_ctf_plan_recon_stops_before_attack():
    ctx = toolkit.CtfContext(target="10.10.10.10", domain="corp.local",
                             username="alice", mode="recon")
    plan = toolkit.build_ctf_plan(ctx)
    keys = [step.key for step in plan.steps]
    assert {"nmap-ports", "nxc-smb", "nxc-ldap", "bloodhound", "import-bh",
            "native-collect", "kerbrute", "paths"} <= set(keys)
    assert not any(step.phase == "attack" for step in plan.steps)
    assert isinstance(plan.missing, list)
    assert plan.missing == [step.key for step in plan.steps if not step.available]
    by_key = {step.key: step for step in plan.steps}
    assert by_key["bloodhound"].argv[0].endswith("bloodhound-python") or \
        by_key["bloodhound"].argv[0] == "bloodhound-python"
    assert "--zip" in by_key["bloodhound"].argv
    assert by_key["import-bh"].argv[:3] == ["adreach", "import", "--input"]
    assert by_key["paths"].argv[:3] == ["adreach", "paths", "--input"]
    assert ctx.base_dn == "DC=corp,DC=local"
    rendered = toolkit.format_plan_human(plan)
    assert "Reconnaissance" in rendered and "Chaîne d'attaque" not in rendered
    assert "$ADREACH_PASSWORD" in rendered
    assert "CORP.LOCAL/alice" not in rendered


def test_ctf_plan_full_contains_chain_and_native_alternatives():
    ctx = toolkit.CtfContext(target="10.10.20.10", domain="corp.local",
                             username="alice", password="S3cret!", mode="full",
                             listener="10.10.14.5", interface="tun0")
    plan = toolkit.build_ctf_plan(ctx)
    by_key = {step.key: step for step in plan.steps}
    for key in ("kerberoast", "asreproast", "nxc-roast", "adcs", "hashcat-tgs",
                "hashcat-asrep", "responder", "relay", "coerce", "winrm",
                "secretsdump", "psexec", "wmiexec"):
        assert key in by_key, key
    assert by_key["hashcat-tgs"].argv[1:3] == ["-m", "13100"]
    assert by_key["hashcat-asrep"].argv[1:3] == ["-m", "18200"]
    assert by_key["responder"].argv[1:3] == ["-I", "tun0"]
    assert "10.10.14.5" in by_key["coerce"].argv
    assert by_key["coerce"].argv[:2] == ["adreach", "coerce"]
    alternatives = {toolkit.render_command(a) for step in plan.steps for a in step.alternatives}
    assert any("adreach roast" in alt for alt in alternatives)
    assert any("adreach dcsync" in alt for alt in alternatives)
    assert any("adreach adcs" in alt for alt in alternatives)
    rendered = toolkit.format_plan_human(plan)
    assert "Chaîne d'attaque" in rendered
    assert "corp.local/alice:S3cret!" in rendered
    assert "Outils manquants" in rendered or plan.missing == []


def test_ctf_plan_hash_uses_pth_without_clear_password():
    ctx = toolkit.CtfContext(target="10.10.20.10", domain="corp.local",
                             username="alice", ntlm_hash=":11223344556677889900aabbccddeeff",
                             mode="full")
    plan = toolkit.build_ctf_plan(ctx)
    by_key = {step.key: step for step in plan.steps}
    assert "-hashes" in by_key["kerberoast"].argv
    assert "-H" in by_key["winrm"].argv
    rendered = toolkit.format_plan_human(plan)
    assert "hash NTLM" in rendered
    assert "S3cret" not in rendered


def test_cli_tools_and_ctf_json(capsys):
    rc = main(["--no-anim", "tools", "--format", "json"])
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert "tools" in payload and "coverage" in payload

    rc = main(["--no-anim", "ctf", "--target", "10.10.10.10", "--domain", "corp.local",
               "--username", "alice", "--mode", "full", "--format", "json"])
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["domain"] == "corp.local"
    assert payload["base_dn"] == "DC=corp,DC=local"
    assert any(step["key"] == "secretsdump" for step in payload["steps"])
    assert "nmap" in payload["steps"][0]["command"]


# ---------------------------------------------------------------------------
# BloodHound importer
# ---------------------------------------------------------------------------

def test_load_bloodhound_buckets_from_zip_and_dir(bh_zip: Path, tmp_path: Path):
    buckets = load_bloodhound(bh_zip)
    assert len(buckets["user"]) == 2
    assert len(buckets["group"]) == 2
    assert len(buckets["computer"]) == 1
    assert len(buckets["domain"]) == 1
    assert len(buckets["ou"]) == 1
    assert len(buckets["gpo"]) == 1

    folder = tmp_path / "bh"
    folder.mkdir()
    for name, payload in _bh_files().items():
        (folder / name).write_text(json.dumps(payload), encoding="utf-8")
    assert sum(len(v) for v in load_bloodhound(folder).values()) == 8
    with pytest.raises(FileNotFoundError):
        load_bloodhound(tmp_path / "missing.zip")


def test_import_bloodhound_maps_members_acls_and_delegation(bh_zip: Path):
    data = import_bloodhound(bh_zip)
    assert data["base_dn"] == DOMAIN_DN
    by_sam = {obj["sam"]: obj for obj in data["objects"]}
    assert by_sam["alice"]["kind"] == "user"
    assert by_sam["alice"]["member_of"] == ["CN=Helpdesk,CN=Users,DC=corp,DC=local"]
    helpdesk = by_sam["Helpdesk"]
    assert helpdesk["kind"] == "group"
    assert helpdesk["members"] == ["CN=Alice,CN=Users,DC=corp,DC=local"]
    assert by_sam["Backup Operators"]["members"] == ["CN=Helpdesk,CN=Users,DC=corp,DC=local"]

    admin = by_sam["backupadmin"]
    assert admin["admin_count"] is True
    assert admin["allows_to_delegate_to"] == ["cifs/files.corp.local"]
    assert {k: admin["aces"][0][k] for k in ("trustee", "right")} == {
        "trustee": HELPDESK, "right": "FORCE_CHANGE_PASSWORD",
    }
    assert admin["aces"][0]["source"] == "bloodhound"
    # Unmapped BloodHound rights are preserved instead of being mislabeled.
    assert [a["RightName"] for a in admin["extra"]["bloodhound_aces"]] == ["DCSync"]

    dc01 = next(obj for obj in data["objects"] if obj["kind"] == "computer")
    assert dc01["sam"] == "DC01$"
    assert dc01["user_account_control"] & 0x00080000  # unconstrained delegation
    assert dc01["allows_to_delegate_to"] == ["cifs/files.corp.local"]
    assert summarize(data)["total"] == 8
    assert summarize(data)["kinds"]["group"] == 2


def test_import_bloodhound_ce_payload_and_fallback_dn(tmp_path: Path):
    folder = tmp_path / "ce"
    folder.mkdir()
    (folder / "users.json").write_text(json.dumps({
        "data": [{
            "ObjectIdentifier": ALICE,
            "Properties": {"name": "alice@CORP.LOCAL", "samaccountname": "alice",
                           "domain": "CORP.LOCAL", "enabled": True,
                           "dontreqpreauth": True},
        }],
        "meta": {"type": "users", "count": 1},
    }), encoding="utf-8")
    data = import_bloodhound(folder)
    obj = data["objects"][0]
    assert obj["dn"] == f"CN=alice,CN=Users,{DOMAIN_DN}"
    assert obj["user_account_control"] & 0x00400000  # DONT_REQ_PREAUTH
    assert obj["sid"] == ALICE
    assert obj["extra"]["dontreqpreauth"] is True


def test_import_bloodhound_paths_and_cli(bh_zip: Path, tmp_path: Path, capsys):
    data = import_bloodhound(bh_zip)
    graph = ADGraph(data["objects"])
    paths = find_paths(graph, "alice")
    assert paths
    assert paths[0][-1].target == "CN=Backup Admin,CN=Users,DC=corp,DC=local"
    assert paths[0][-1].label == "ForceChangePassword"
    assert any(p[-1].target == "CN=Backup Operators,CN=Users,DC=corp,DC=local" for p in paths)

    # A raw BloodHound ZIP is accepted directly by paths/export/import.
    rc = main(["--no-anim", "paths", "--input", str(bh_zip), "--from", "alice"])
    assert rc == 0
    out = capsys.readouterr().out
    assert "alice" in out and "backupadmin" in out

    target = tmp_path / "adreach-data.json"
    rc = main(["--no-anim", "import", "-i", str(bh_zip), "-o", str(target), "-f", "json"])
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["total"] == 8 and Path(payload["output"]) == target
    written = json.loads(target.read_text(encoding="utf-8"))
    assert len(written["objects"]) == 8

    rc = main(["--no-anim", "import", "-i", str(tmp_path / "nope.zip")])
    assert rc == 2
    assert "error:" in capsys.readouterr().err


def test_bloodhound_roundtrip_export(tmp_path: Path):
    graph = ADGraph(json.loads(SAMPLE.read_text(encoding="utf-8"))["objects"])
    exported = tmp_path / "export.json"
    exported.write_text(json.dumps(graph.export_bloodhound()), encoding="utf-8")
    data = import_bloodhound(exported)
    roundtrip = ADGraph(data["objects"])
    paths = find_paths(roundtrip, "alice")
    assert paths
    assert any(p[-1].target == graph.resolve("backup-admin") for p in paths)
