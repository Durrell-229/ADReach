import json
from pathlib import Path

import pytest

from adreach.collector import parse_ldap_url
from adreach.graph import ADGraph
from adreach.report import find_paths, format_human, format_json, format_markdown

SAMPLE = Path(__file__).resolve().parent.parent / "examples" / "sample-domain.json"


def load_graph() -> ADGraph:
    data = json.loads(SAMPLE.read_text(encoding="utf-8"))
    return ADGraph(data["objects"])


def test_parse_ldap_url_is_strict():
    assert parse_ldap_url("ldaps://dc01.corp.local") == ("dc01.corp.local", 636, True)
    assert parse_ldap_url("ldap://dc01.corp.local:389") == ("dc01.corp.local", 389, False)
    with pytest.raises(ValueError):
        parse_ldap_url("http://dc01.corp.local")
    with pytest.raises(ValueError):
        parse_ldap_url("ldap://dc01.corp.local:22")


def test_graph_finds_member_of_acl_path():
    g = load_graph()
    assert g.resolve("alice") == "CN=Alice,OU=Users,DC=corp,DC=local"
    paths = g.paths_to_high_value("alice", max_depth=4)
    assert paths
    labels = [[e.label for e in p] for p in paths]
    assert ["MemberOf", "GenericAll"] in labels


def test_find_paths_to_named_target():
    g = load_graph()
    paths = find_paths(g, "alice", "backup-admin", max_depth=4)
    assert paths
    first = paths[0]
    assert first[-1].target == "CN=Backup Admin,OU=Users,DC=corp,DC=local"
    assert first[0].label == "MemberOf"
    assert first[1].label == "GenericAll"


def test_no_path_for_unknown_source():
    g = load_graph()
    assert find_paths(g, "nobody") == []


def test_report_formats_are_consistent():
    g = load_graph()
    paths = find_paths(g, "alice", None, 4)
    human = format_human(g, "alice", paths)
    assert "MemberOf" in human
    assert "GenericAll" in human
    as_json = json.loads(format_json(g, "alice", None, paths))
    assert as_json["source"] == "alice"
    assert as_json["paths"]
    md = format_markdown(g, "alice", None, paths)
    assert "## Reachable paths" in md
    assert "## " in md


def test_high_value_detection_and_dangling_refs():
    g = load_graph()
    hv = [o.sam for o in g.high_value_objects()]
    assert "Domain Admins" in hv
    assert "backup-admin" in hv
    assert g.dangling_references() == []
