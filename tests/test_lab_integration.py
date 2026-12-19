"""Integration tests against a local LDAP server (Lab mode).

The tests are skipped unless ``ADREACH_LAB_SERVER`` points to a running
LDAP/AD lab. They exercise the full chain:

    collect -> paths -> exploit (dry-run) -> exploit (confirmed, scoped)

Set the following environment variables to enable them::

    ADREACH_LAB_SERVER=ldap://127.0.0.1:1389
    ADREACH_LAB_BASE_DN=DC=lab,DC=local
    ADREACH_LAB_USER=cn=admin,dc=lab,dc=local
    ADREACH_LAB_PASSWORD=secret
"""
from __future__ import annotations

import os

import pytest

from adreach.collector import LDAPCollector
from adreach.exploit import ExploitExecutor, ExploitPlanner
from adreach.graph import ADGraph
from adreach.ldap_session import LDAPSession
from adreach.report import find_paths

LAB_SERVER = os.environ.get("ADREACH_LAB_SERVER")
LAB_BASE_DN = os.environ.get("ADREACH_LAB_BASE_DN", "DC=lab,DC=local")
LAB_USER = os.environ.get("ADREACH_LAB_USER", "cn=admin,dc=lab,dc=local")
LAB_PASSWORD = os.environ.get("ADREACH_LAB_PASSWORD", "secret")

pytestmark = pytest.mark.skipif(not LAB_SERVER, reason="ADREACH_LAB_SERVER not set (lab mode disabled)")


def _collect():
    collector = LDAPCollector(LAB_SERVER, LAB_BASE_DN, LAB_USER, LAB_PASSWORD)
    return collector.collect()


def test_lab_collect_and_paths():
    data = _collect()
    graph = ADGraph(data["objects"])
    assert graph.objects
    # Every object must resolve inside the lab base DN.
    for obj in graph.objects.values():
        assert obj.dn.lower().endswith(LAB_BASE_DN.lower())


def test_lab_exploit_dry_run_then_confirm(monkeypatch):
    data = _collect()
    graph = ADGraph(data["objects"])
    source = os.environ.get("ADREACH_LAB_SOURCE", "labuser")
    assert graph.resolve(source), f"source user {source!r} missing in lab"

    paths = find_paths(graph, source, None, max_depth=4)
    if not paths:
        pytest.skip("lab graph has no escalation path for the configured source")

    planner = ExploitPlanner(graph, base_dn=LAB_BASE_DN)
    actions = planner.plan(paths[0])
    assert actions

    # Dry-run first: no mutation must be attempted.
    session = LDAPSession(LAB_SERVER, LAB_BASE_DN, LAB_USER, LAB_PASSWORD, allow_writes=True).connect()
    try:
        dry = ExploitExecutor(
            session, base_dn=LAB_BASE_DN, operator="lab-test", actor_sid="S-1-5-21-1000-1001-3000"
        )
        results = dry.execute_plan(actions)
        assert all(not r.executed for r in results)

        # Confirmed run within scope.
        executor = ExploitExecutor(
            session, base_dn=LAB_BASE_DN, confirm=True, run=True, operator="lab-test",
            actor_sid="S-1-5-21-1000-1001-3000",
        )
        results = executor.execute_plan(actions, password="LabReset!2026")
        assert executor.audit
        assert any(r.executed for r in results)
    finally:
        session.close()


def test_lab_write_owner_and_write_dacl():
    data = _collect()
    graph = ADGraph(data["objects"])
    assert graph.resolve("svc-delegate") and graph.resolve("svc-target")

    session = LDAPSession(LAB_SERVER, LAB_BASE_DN, LAB_USER, LAB_PASSWORD, allow_writes=True).connect()
    try:
        executor = ExploitExecutor(
            session,
            base_dn=LAB_BASE_DN,
            confirm=True,
            run=True,
            operator="lab-test",
            actor_sid="S-1-5-21-1000-1001-3000",
        )
        planner = ExploitPlanner(graph, base_dn=LAB_BASE_DN)
        # WriteOwner on svc-delegate (reader has WriteOwner there)
        owner_edge = next(
            (e for e in graph.edges_from("reader") if e.label == "WriteOwner" and "svc-delegate" in e.target),
            None,
        )
        assert owner_edge is not None, "lab ACL for WriteOwner missing"
        owner_action = planner.action_for_edge(owner_edge)
        result = executor.execute(owner_action)
        assert result.executed and result.success, result.output
        raw = session.read_security_descriptor(owner_edge.target)
        from adreach.security_descriptor import parse_security_descriptor_owner

        assert parse_security_descriptor_owner(raw) == "S-1-5-21-1000-1001-3000"

        # WriteDACL on svc-target (reader has WriteDACL there)
        dacl_edge = next(
            (e for e in graph.edges_from("reader") if e.label == "WriteDACL" and "svc-target" in e.target),
            None,
        )
        assert dacl_edge is not None, "lab ACL for WriteDACL missing"
        dacl_action = planner.action_for_edge(dacl_edge)
        result = executor.execute(dacl_action)
        assert result.executed and result.success, result.output
        raw_after = session.read_security_descriptor(dacl_edge.target)
        from adreach.security_descriptor import parse_security_descriptor

        aces = parse_security_descriptor(raw_after)
        assert any(ace["trustee"] == "S-1-5-21-1000-1001-3000" for ace in aces)
    finally:
        session.close()


def test_lab_delegation_plan():
    data = _collect()
    graph = ADGraph(data["objects"])
    planner = ExploitPlanner(graph, base_dn=LAB_BASE_DN)
    edge = next((e for e in graph.edges_from("svc-delegate") if e.label == "AllowedToDelegateTo"), None)
    assert edge is not None, "lab delegation edge missing"
    action = planner.action_for_edge(edge)

    session = LDAPSession(LAB_SERVER, LAB_BASE_DN, LAB_USER, LAB_PASSWORD, allow_writes=True).connect()
    try:
        executor = ExploitExecutor(session, base_dn=LAB_BASE_DN, confirm=True, run=True, operator="lab-test")
        result = executor.execute(action, delegation_target="cifs/dc01.lab.local")
        # Kerberos ticket creation is intentionally manual: plan is emitted, not executed.
        assert not result.executed
        assert "impacket-getST" in result.output
        assert "cifs/dc01.lab.local" in result.output
    finally:
        session.close()
