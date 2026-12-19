"""Command-line interface for ADReach."""
from __future__ import annotations

import argparse
import json
import logging
import os
import sys
from pathlib import Path
from typing import Any

from . import __version__
from .collector import LDAPCollector
from .exploit import ExploitExecutor, ExploitPlanner
from .graph import ADGraph
from .ldap_session import LDAPSession
from .report import format_human, format_json, format_markdown, find_paths

BANNER = r"""
    _   ___  ____                 _     
   / \ / _ \|  _ \ _ __ ___  __ _| |__  
  / _ \ | | | |_) | '__/ _ \/ _` | '_ \ 
 / ___ \ |_| |  _ <| | |  __/ (_| | | | |
/_/   \_\___/|_| \_\_|  \___|\__,_|_| |_|
"""


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="adreach",
        description="ADReach — Active Directory path-of-least-privilege auditor (read-only)",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    collect = sub.add_parser("collect", help="Collect AD objects over LDAP into a JSON graph")
    collect.add_argument("--server", required=True, help="LDAP URL or host, e.g. ldaps://dc01.corp.local")
    collect.add_argument("--base-dn", required=True, help="Base DN, e.g. DC=corp,DC=local")
    collect.add_argument("--username", required=True, help="Bind account (UPN or DOMAIN\\user)")
    collect.add_argument("--password", default=None, help="Password (prefer ADREACH_PASSWORD env)")
    collect.add_argument("--output", "-o", default="adreach-data.json", help="Output JSON file")

    paths = sub.add_parser("paths", help="Compute reachable privilege escalation paths")
    paths.add_argument("--input", "-i", required=True, help="Collected JSON file")
    paths.add_argument("--from", dest="source", required=True, help="Starting account/group (sam, UPN or DN)")
    paths.add_argument("--to", dest="target", default=None, help="Target account/group (default: any high-value object)")
    paths.add_argument("--max-depth", type=int, default=6, help="Maximum path depth (default: 6)")
    paths.add_argument("--format", "-f", choices=["human", "json", "markdown"], default="human")
    paths.add_argument("--output", "-o", default=None, help="Write report to file instead of stdout")

    export = sub.add_parser("export", help="Export collected data as BloodHound-compatible JSON")
    export.add_argument("--input", "-i", required=True)
    export.add_argument("--output", "-o", required=True, help="Output .json file")

    exploit = sub.add_parser(
        "exploit",
        help="Plan and (optionally) execute an escalation path (dry-run by default)",
    )
    exploit.add_argument("--input", "-i", required=True, help="Collected JSON file")
    exploit.add_argument("--from", dest="source", required=True, help="Starting account/group")
    exploit.add_argument("--to", dest="target", default=None, help="Target account/group")
    exploit.add_argument("--max-depth", type=int, default=6)
    exploit.add_argument("--server", default=None, help="LDAP URL (needed to execute)")
    exploit.add_argument("--base-dn", default=None, help="Authorized base DN (scope guard)")
    exploit.add_argument("--username", default=None, help="Bind account")
    exploit.add_argument("--password", default=None, help="Bind password (or ADREACH_PASSWORD env)")
    exploit.add_argument("--new-password", default=None, help="Target password for ForceChangePassword")
    exploit.add_argument("--spn", default=None, help="SPN to set for GenericWrite/GenericAll actions")
    exploit.add_argument("--actor-sid", default=None, help="SID of the acting account (required for WriteDACL/WriteOwner)")
    exploit.add_argument("--right", default="GENERIC_ALL", help="Right granted by WriteDACL (default: GENERIC_ALL)")
    exploit.add_argument(
        "--delegation-target",
        default=None,
        help="Target SPN for delegation, e.g. cifs/dc01.corp.local (Kerberos plan)",
    )
    exploit.add_argument("--confirm", action="store_true", help="Authorize the planned actions")
    exploit.add_argument("--run", action="store_true", help="Actually execute against the domain")
    exploit.add_argument("--operator", default="unknown", help="Operator name for the audit log")
    exploit.add_argument("--format", "-f", choices=["human", "json"], default="human")
    exploit.add_argument("--output", "-o", default=None, help="Write exploit report JSON")
    exploit.add_argument("--audit-log", default=None, help="Write audit trail JSON")

    return parser


def _load_graph(path: str) -> ADGraph:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    objects = data.get("objects", data if isinstance(data, list) else [])
    return ADGraph(objects)


def _collect(args: argparse.Namespace) -> int:
    password = args.password or os.environ.get("ADREACH_PASSWORD")
    if not password:
        print("error: password required via --password or ADREACH_PASSWORD", file=sys.stderr)
        return 2
    collector = LDAPCollector(args.server, args.base_dn, args.username, password)
    data = collector.collect()
    out = Path(args.output)
    out.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"Collected {len(data['objects'])} objects → {out}")
    return 0


def _paths(args: argparse.Namespace) -> int:
    graph = _load_graph(args.input)
    found = find_paths(graph, args.source, args.target, args.max_depth)
    if args.format == "json":
        rendered = format_json(graph, args.source, args.target, found)
    elif args.format == "markdown":
        rendered = format_markdown(graph, args.source, args.target, found)
    else:
        rendered = format_human(graph, args.source, found)
    if args.output:
        Path(args.output).write_text(rendered, encoding="utf-8")
        print(f"Wrote {len(found)} path(s) → {args.output}")
    else:
        print(rendered)
    return 0


def _export(args: argparse.Namespace) -> int:
    graph = _load_graph(args.input)
    out = Path(args.output)
    out.write_text(json.dumps(graph.export_bloodhound(), indent=2), encoding="utf-8")
    print(f"Exported {len(graph.objects)} objects → {out}")
    return 0


def _exploit(args: argparse.Namespace) -> int:
    graph = _load_graph(args.input)
    base_dn = args.base_dn
    if not base_dn:
        data = json.loads(Path(args.input).read_text(encoding="utf-8"))
        base_dn = data.get("base_dn", "")
    found = find_paths(graph, args.source, args.target, args.max_depth)
    if not found and args.delegation_target:
        # Delegation plans do not require a high-value target path: look for a
        # delegation edge from the source directly.
        from .report import find_paths as _find

        source_dn = graph.resolve(args.source)
        delegate_edges = [e for e in graph.edges_from(source_dn or args.source) if e.label == "AllowedToDelegateTo"]
        found = [[e] for e in delegate_edges]
    if not found:
        print(f"No reachable path from {args.source}. Nothing to exploit.")
        return 1
    planner = ExploitPlanner(graph, base_dn=base_dn)
    actions = planner.plan(found[0])

    results = []
    executor = None
    # A delegation action is a Kerberos plan and never writes to LDAP, so it
    # does not need an LDAP session even when --confirm --run is passed.
    needs_ldap = any(not (a.action == "delegation") for a in actions)
    if args.run and args.confirm and not needs_ldap:
        executor = ExploitExecutor(
            LDAPSession(args.server or "ldap://dry-run", base_dn, args.username or "", ""),
            base_dn=base_dn,
            confirm=False,
            operator=args.operator,
            run=False,
        )
        results = executor.execute_plan(
            actions,
            password=args.new_password,
            spn=args.spn,
            delegation_target=args.delegation_target,
        )
    elif args.run and args.confirm:
        if not (args.server and args.username and (args.password or os.environ.get("ADREACH_PASSWORD"))):
            print(
                "error: --run --confirm requires --server, --username and a password "
                "(--password or ADREACH_PASSWORD)",
                file=sys.stderr,
            )
            return 2
        password = args.password or os.environ.get("ADREACH_PASSWORD")
        session = LDAPSession(
            args.server,
            base_dn,
            args.username,
            password,
            allow_writes=True,
        ).connect()
        try:
            executor = ExploitExecutor(
                session, base_dn=base_dn, confirm=True, operator=args.operator, run=True,
                actor_sid=args.actor_sid or "", actor_name=args.username or "",
            )
            results = executor.execute_plan(
                actions,
                password=args.new_password,
                spn=args.spn,
                delegation_target=args.delegation_target,
            )
        finally:
            session.close()
    else:
        executor = ExploitExecutor(
            LDAPSession(args.server or "ldap://dry-run", base_dn, args.username or "", ""),
            base_dn=base_dn,
            confirm=False,
            operator=args.operator,
            run=False,
        )
        results = executor.execute_plan(
            actions,
            password=args.new_password,
            spn=args.spn,
            delegation_target=args.delegation_target,
        )

    if args.audit_log and executor is not None:
        Path(args.audit_log).write_text(
            json.dumps(executor.audit, indent=2, ensure_ascii=False), encoding="utf-8"
        )

    if args.format == "json" or args.output:
        payload = [r.action.to_dict() | {"executed": r.executed, "success": r.success, "output": r.output}
                   for r in results]
        rendered = json.dumps(payload, indent=2, ensure_ascii=False)
    else:
        lines = []
        for result in results:
            state = "OK" if result.success else ("SKIP" if not result.executed else "FAIL")
            lines.append(f"[{state}] {result.action.action}: {result.output}")
        rendered = "\n".join(lines)
    if args.output:
        Path(args.output).write_text(rendered, encoding="utf-8")
        print(f"Wrote exploit report → {args.output}")
    else:
        print(rendered)
    return 0 if all(r.success or not r.executed for r in results) else 1


def main(argv: list[str] | None = None) -> int:
    logging.basicConfig(level=logging.WARNING, format="%(levelname)s %(name)s: %(message)s")
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "collect":
        return _collect(args)
    if args.command == "paths":
        return _paths(args)
    if args.command == "export":
        return _export(args)
    if args.command == "exploit":
        return _exploit(args)
    parser.print_help()
    return 1


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
