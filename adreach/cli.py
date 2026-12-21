"""Command-line interface for ADReach."""
from __future__ import annotations

import argparse
import json
import logging
import os
import sys
from pathlib import Path
from typing import Any

from . import __version__, splash
from .collector import LDAPCollector
from .exploit import ExploitExecutor, ExploitPlanner, SafetyError
from .graph import ADGraph
from .ldap_session import LDAPSession
from .report import format_human, format_json, format_markdown, find_paths

BANNER = splash.BANNER


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="adreach",
        description="ADReach — Active Directory path-of-least-privilege auditor (read-only)",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument(
        "--no-anim",
        action="store_true",
        help="Skip the startup animation (also: ADREACH_NO_ANIM=1)",
    )
    sub = parser.add_subparsers(dest="command", required=False)

    splash_cmd = sub.add_parser("splash", help="Replay the animated startup logo")
    splash_cmd.add_argument("--duration", type=float, default=2.1, help="Animation length in seconds")

    tui_cmd = sub.add_parser("tui", help="Open the interactive terminal UI (ADReach TUI)")
    tui_cmd.add_argument("--duration", type=float, default=2.1, help="Splash animation length in seconds")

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

    # --- v0.4 attack-chain subcommands -------------------------------------
    roast = sub.add_parser("roast", help="Kerberoast / AS-REP roast / targeted kerberoast")
    roast.add_argument("--mode", choices=["kerberoast", "asreproast", "targeted"], default="kerberoast")
    roast.add_argument("--server", required=True, help="LDAP URL or host")
    roast.add_argument("--base-dn", required=True, help="Authorized base DN (scope guard)")
    roast.add_argument("--username", required=True, help="Bind / acting account")
    roast.add_argument("--password", default=None, help="Password (or ADREACH_PASSWORD env)")
    roast.add_argument("--kdc", default=None, help="KDC host (defaults to --server host)")
    roast.add_argument("--target", default=None, help="Target user (targeted mode)")
    roast.add_argument("--spn", default=None, help="Temporary SPN (targeted mode)")
    roast.add_argument("--confirm", action="store_true", help="Authorize LDAP writes (targeted)")
    roast.add_argument("--run", action="store_true", help="Execute LDAP writes (targeted)")
    roast.add_argument("--operator", default="unknown")
    roast.add_argument("--audit-log", default=None)
    roast.add_argument("--format", "-f", choices=["human", "json"], default="human")
    roast.add_argument("--output", "-o", default=None)

    rbcd = sub.add_parser("rbcd", help="Write / restore RBCD delegation (dry-run by default)")
    rbcd.add_argument("--target", required=True, help="Target computer to delegate to")
    rbcd.add_argument("--attacker", default="", help="Attacker computer account (sam ending with '$')")
    rbcd.add_argument("--server", required=True)
    rbcd.add_argument("--base-dn", required=True)
    rbcd.add_argument("--username", required=True)
    rbcd.add_argument("--password", default=None)
    rbcd.add_argument("--realm", default="")
    rbcd.add_argument("--kdc", default="")
    rbcd.add_argument("--restore", action="store_true", help="Restore previous attribute state")
    rbcd.add_argument("--backup-b64", default="", help="Base64 backup SD to restore")
    rbcd.add_argument("--confirm", action="store_true")
    rbcd.add_argument("--run", action="store_true")
    rbcd.add_argument("--operator", default="unknown")
    rbcd.add_argument("--audit-log", default=None)
    rbcd.add_argument("--format", "-f", choices=["human", "json"], default="human")
    rbcd.add_argument("--output", "-o", default=None)

    adcs = sub.add_parser("adcs", help="Enumerate ADCS CAs/templates and audit ESC1–ESC8")
    adcs.add_argument("--server", required=True)
    adcs.add_argument("--base-dn", required=True)
    adcs.add_argument("--username", required=True)
    adcs.add_argument("--password", default=None)
    adcs.add_argument("--actor", default="", help="Actor account (user@domain or sam)")
    adcs.add_argument("--actor-sid", default="", help="Actor SID for ACL checks")
    adcs.add_argument("--realm", default="")
    adcs.add_argument("--dc-ip", default="")
    adcs.add_argument("--format", "-f", choices=["human", "json"], default="human")
    adcs.add_argument("--output", "-o", default=None)

    coerce = sub.add_parser("coerce", help="Coerce a host to authenticate (MS-RPRN/EFSRPC/DFSNM)")
    coerce.add_argument("--target", required=True, help="Target host/IP to coerce")
    coerce.add_argument("--target-ip", default="", help="Resolved IP if target is a hostname")
    coerce.add_argument("--listener", required=True, help="Listener host/IP (SMB or relay)")
    coerce.add_argument("--method", choices=["rprn", "efsrpc", "dfscoerce", "all"], default="all")
    coerce.add_argument("--scope-host", action="append", default=[], help="Explicitly authorized target host")
    coerce.add_argument("--server", default=None, help="LDAP URL for scope resolution / credentials")
    coerce.add_argument("--base-dn", default=None)
    coerce.add_argument("--username", default="")
    coerce.add_argument("--password", default=None)
    coerce.add_argument("--domain", default="")
    coerce.add_argument("--hashes", default="", help="LMHASH:NTHASH for RPC authentication")
    coerce.add_argument("--kerberos", action="store_true")
    coerce.add_argument("--dc-ip", default="")
    coerce.add_argument("--confirm", action="store_true")
    coerce.add_argument("--run", action="store_true")
    coerce.add_argument("--operator", default="unknown")
    coerce.add_argument("--audit-log", default=None)
    coerce.add_argument("--format", "-f", choices=["human", "json"], default="human")
    coerce.add_argument("--output", "-o", default=None)

    dcsync = sub.add_parser("dcsync", help="Audit DCSync ACL rights and emit a secretsdump plan")
    dcsync.add_argument("--server", required=True)
    dcsync.add_argument("--base-dn", required=True)
    dcsync.add_argument("--username", required=True)
    dcsync.add_argument("--password", default=None)
    dcsync.add_argument("--actor", default="", help="Account to check (defaults to --username)")
    dcsync.add_argument("--actor-sid", default="")
    dcsync.add_argument("--kdc", default="")
    dcsync.add_argument("--just-dc-user", default="krbtgt")
    dcsync.add_argument("--confirm", action="store_true")
    dcsync.add_argument("--run", action="store_true")
    dcsync.add_argument("--operator", default="unknown")
    dcsync.add_argument("--audit-log", default=None)
    dcsync.add_argument("--format", "-f", choices=["human", "json"], default="human")
    dcsync.add_argument("--output", "-o", default=None)

    tools = sub.add_parser("tools", help="Detect the AD / CTF toolchain available on this host")
    tools.add_argument("--format", "-f", choices=["human", "json"], default="human")
    tools.add_argument("--output", "-o", default=None)

    ctf = sub.add_parser("ctf", help="Generate a ready-to-run AD CTF plan (recon → attack)")
    ctf.add_argument("--target", required=True, help="Target host/IP")
    ctf.add_argument("--domain", required=True, help="AD domain, e.g. corp.local")
    ctf.add_argument("--username", required=True, help="Initial / bind account")
    ctf.add_argument("--password", default=None, help="Password (or ADREACH_PASSWORD env)")
    ctf.add_argument("--hash", default=None, help="NTLM hash for pass-the-hash (user:hash or :hash)")
    ctf.add_argument("--dc", default=None, help="DC host/IP (default: same as --target)")
    ctf.add_argument("--base-dn", default=None, help="Base DN (default: derived from --domain)")
    ctf.add_argument("--mode", choices=["recon", "full"], default="recon",
                     help="recon: enumeration plans; full: add attack chains")
    ctf.add_argument("--users-file", default="users.txt", help="User wordlist for kerbrute")
    ctf.add_argument("--wordlist", default="rockyou.txt", help="Wordlist for hashcat")
    ctf.add_argument("--listener", default="", help="Attacker IP for coercion/relay")
    ctf.add_argument("--interface", default="tun0", help="Attacker interface (Responder)")
    ctf.add_argument("--format", "-f", choices=["human", "json"], default="human")
    ctf.add_argument("--output", "-o", default=None)

    imp = sub.add_parser("import", help="Import BloodHound data (bloodhound.py, SharpHound) into ADReach")
    imp.add_argument("--input", "-i", required=True, help="BloodHound .zip, folder or .json file")
    imp.add_argument("--output", "-o", default="adreach-data.json", help="Output ADReach graph JSON")
    imp.add_argument("--base-dn", default=None, help="Override base DN")
    imp.add_argument("--domain", default=None, help="Override domain name")
    imp.add_argument("--format", "-f", choices=["human", "json"], default="human")

    return parser


def _load_graph(path: str) -> ADGraph:
    src = Path(path)
    if not src.exists():
        raise SafetyError(
            f"input graph not found: {path} (run 'collect' first, or use examples/sample-domain.json)"
        )
    if src.is_dir() or src.suffix.lower() == ".zip":
        from .bh_import import import_bloodhound

        try:
            return ADGraph(import_bloodhound(src).get("objects", []))
        except (ValueError, json.JSONDecodeError, OSError) as exc:
            raise SafetyError(f"invalid BloodHound input in {path}: {exc}") from exc
    try:
        data = json.loads(src.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise SafetyError(f"invalid JSON in {path}: {exc}") from exc
    is_bloodhound = (
        isinstance(data, list)
        and bool(data)
        and isinstance(data[0], dict)
        and ("ObjectIdentifier" in data[0] or "Properties" in data[0])
    ) or (isinstance(data, dict) and isinstance(data.get("data"), list))
    if is_bloodhound:
        from .bh_import import import_bloodhound

        try:
            data = import_bloodhound(src)
        except (ValueError, json.JSONDecodeError, OSError) as exc:
            raise SafetyError(f"invalid BloodHound input in {path}: {exc}") from exc
    objects = data.get("objects", data if isinstance(data, list) else [])
    return ADGraph(objects)


def _collect(args: argparse.Namespace) -> int:
    password = args.password or os.environ.get("ADREACH_PASSWORD")
    if not password:
        print("error: password required via --password or ADREACH_PASSWORD", file=sys.stderr)
        return 2
    collector = LDAPCollector(args.server, args.base_dn, args.username, password)
    try:
        data = collector.collect()
    except RuntimeError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except Exception as exc:
        if type(exc).__module__.startswith("ldap3"):
            print(
                f"error: LDAP connection failed for {args.server}: {exc} "
                "(check hostname, DNS and port 389/636)",
                file=sys.stderr,
            )
            return 2
        raise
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


def _require_password(args: argparse.Namespace) -> str:
    password = args.password or os.environ.get("ADREACH_PASSWORD")
    if not password:
        raise SystemExit("error: password required via --password or ADREACH_PASSWORD")
    return password


def _emit(rendered: str, output: str | None) -> None:
    if output:
        Path(output).write_text(rendered, encoding="utf-8")
        print(f"Wrote report → {output}")
    else:
        print(rendered)


def _tools(args: argparse.Namespace) -> int:
    from . import toolkit

    statuses = toolkit.detect_tools()
    rendered = (
        toolkit.format_tools_json(statuses)
        if args.format == "json"
        else toolkit.format_tools_human(statuses)
    )
    _emit(rendered, args.output)
    return 0


def _ctf(args: argparse.Namespace) -> int:
    from . import toolkit

    ctx = toolkit.parse_plan_args(args)
    plan = toolkit.build_ctf_plan(ctx)
    rendered = plan.to_json() if args.format == "json" else toolkit.format_plan_human(plan)
    _emit(rendered, args.output)
    return 0


def _import(args: argparse.Namespace) -> int:
    from .bh_import import import_bloodhound, summarize

    try:
        data = import_bloodhound(args.input, base_dn=args.base_dn, domain=args.domain)
    except (FileNotFoundError, ValueError, json.JSONDecodeError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    out = Path(args.output)
    out.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
    summary = summarize(data)
    if args.format == "json":
        print(json.dumps({"output": str(out), **summary}, indent=2, ensure_ascii=False))
    else:
        kinds = " · ".join(f"{count} {kind}" for kind, count in sorted(summary["kinds"].items()))
        print(f"Imported {summary['total']} objects ({kinds}) from {args.input} → {out}")
    return 0


def _roast(args: argparse.Namespace) -> int:
    from .kerberos import KerberosClientError, normalize_kdc, request_tgt
    from .roast import (
        TargetedKerberoast,
        find_asrep_roastable_users,
        find_kerberoastable_users,
        roast_asrep,
        roast_kerberoastable,
    )

    password = _require_password(args)
    base_dn = args.base_dn
    realm = TargetedKerberoast.realm_from_base(base_dn)
    kdc = normalize_kdc(args.kdc or args.server)

    if args.mode == "targeted":
        if not args.target or not args.spn:
            print("error: targeted mode requires --target and --spn", file=sys.stderr)
            return 2
        allow_writes = bool(args.confirm and args.run)
        session = LDAPSession(
            args.server, base_dn, args.username, password, allow_writes=allow_writes
        ).connect()
        try:
            engine = TargetedKerberoast(
                session, base_dn, confirm=args.confirm, run=args.run,
                operator=args.operator, realm=realm, kdc=kdc,
            )
            result = engine.execute(
                args.target, args.spn, actor_username=args.username, actor_password=password
            )
            audit = engine.audit
        finally:
            session.close()
        if args.audit_log:
            Path(args.audit_log).write_text(json.dumps(audit, indent=2, ensure_ascii=False), encoding="utf-8")
        if args.format == "json":
            rendered = json.dumps(result.to_dict(), indent=2, ensure_ascii=False)
        else:
            state = "OK" if result.success else ("SKIP" if not result.executed else "FAIL")
            rendered = f"[{state}] {result.target_sam}: {result.output}"
            if result.hash:
                rendered += "\n" + result.hash
        _emit(rendered, args.output)
        return 0 if result.success or not result.executed else 1

    session = LDAPSession(args.server, base_dn, args.username, password, allow_writes=False).connect()
    try:
        if args.mode == "kerberoast":
            targets = find_kerberoastable_users(session, base_dn)
        else:
            targets = find_asrep_roastable_users(session, base_dn)
    finally:
        session.close()

    rows: list[dict[str, Any]] = []
    if args.mode == "kerberoast":
        if not targets:
            payload: dict[str, Any] = {"mode": args.mode, "realm": realm, "kdc": kdc, "results": []}
        else:
            try:
                tgt = request_tgt(args.username, realm, kdc, password=password)
            except KerberosClientError as exc:
                print(f"error: {exc}", file=sys.stderr)
                return 1
            for target in targets:
                for row in roast_kerberoastable(tgt, target):
                    rows.append(row)
            payload = {"mode": args.mode, "realm": realm, "kdc": kdc, "results": rows}
    else:
        for target in targets:
            rows.append(roast_asrep(realm, kdc, target))
        payload = {"mode": args.mode, "realm": realm, "kdc": kdc, "results": rows}
    payload["targets"] = [t.to_dict() for t in targets]

    if args.format == "json":
        rendered = json.dumps(payload, indent=2, ensure_ascii=False)
    else:
        lines = [f"{args.mode} — realm {realm} kdc {kdc} — {len(targets)} target(s)"]
        for row in rows:
            if row.get("error"):
                lines.append(f"[SKIP] {row['account']}: {row.get('spn', '')} {row['error']}")
            else:
                prefix = f"{row['account']} {row['spn']}: " if row.get("spn") else f"{row['account']}: "
                lines.append(prefix + row["hash"])
        rendered = "\n".join(lines)
    _emit(rendered, args.output)
    return 0 if any(not row.get("error") for row in rows) or not rows else 1


def _rbcd(args: argparse.Namespace) -> int:
    from .rbcd import RBCDExecutor

    password = _require_password(args)
    allow_writes = bool(args.confirm and args.run)
    session = LDAPSession(
        args.server, args.base_dn, args.username, password, allow_writes=allow_writes
    ).connect()
    try:
        engine = RBCDExecutor(
            session, args.base_dn, confirm=args.confirm, run=args.run,
            operator=args.operator, realm=args.realm, kdc=args.kdc,
        )
        if args.restore:
            result = engine.restore(args.target, args.backup_b64)
        else:
            if not args.attacker:
                print("error: --attacker is required unless --restore is used", file=sys.stderr)
                return 2
            result = engine.execute(args.target, args.attacker)
        audit = engine.audit
    finally:
        session.close()
    if args.audit_log:
        Path(args.audit_log).write_text(json.dumps(audit, indent=2, ensure_ascii=False), encoding="utf-8")
    if args.format == "json":
        rendered = json.dumps(result.to_dict(), indent=2, ensure_ascii=False)
    else:
        state = "OK" if result.success else ("SKIP" if not result.executed else "FAIL")
        rendered = f"[{state}] {result.plan.summary}\n{result.output}"
        if result.backup_b64:
            rendered += f"\nbackup-b64: {result.backup_b64}"
    _emit(rendered, args.output)
    return 0 if result.success or not result.executed else 1


def _adcs(args: argparse.Namespace) -> int:
    from .adcs import analyze_adcs, format_human

    password = _require_password(args)
    session = LDAPSession(
        args.server, args.base_dn, args.username, password, allow_writes=False
    ).connect()
    try:
        report = analyze_adcs(
            session, args.base_dn, actor_identifier=args.actor or args.username,
            actor_sid=args.actor_sid, realm=args.realm, dc_ip=args.dc_ip,
        )
    finally:
        session.close()
    rendered = json.dumps(report, indent=2, ensure_ascii=False) if args.format == "json" else format_human(report)
    _emit(rendered, args.output)
    return 0


def _coerce(args: argparse.Namespace) -> int:
    from .coerce import CoercionExecutor
    from .rbcd import realm_from_base

    password = args.password or os.environ.get("ADREACH_PASSWORD") or ""
    if args.confirm and args.run and not args.username:
        print("error: --confirm --run requires --username for RPC authentication", file=sys.stderr)
        return 2
    ldap_session = None
    if args.server and args.base_dn and not args.scope_host:
        ldap_session = LDAPSession(
            args.server, args.base_dn, args.username, password, allow_writes=False
        ).connect()
    lmhash = nthash = ""
    if args.hashes:
        if ":" not in args.hashes:
            print("error: --hashes must be LMHASH:NTHASH", file=sys.stderr)
            return 2
        lmhash, nthash = args.hashes.split(":", 1)
    domain = args.domain or (realm_from_base(args.base_dn) if args.base_dn else "")
    try:
        engine = CoercionExecutor(
            session=ldap_session, base_dn=args.base_dn or "", scope_hosts=args.scope_host,
            confirm=args.confirm, run=args.run, operator=args.operator,
        )
        results = engine.execute(
            args.target, args.listener, method=args.method, target_ip=args.target_ip,
            username=args.username, password=password, domain=domain,
            lmhash=lmhash, nthash=nthash, kerberos=args.kerberos, dc_host=args.dc_ip,
        )
        audit = engine.audit
    finally:
        if ldap_session is not None:
            ldap_session.close()
    if args.audit_log:
        Path(args.audit_log).write_text(json.dumps(audit, indent=2, ensure_ascii=False), encoding="utf-8")
    if args.format == "json":
        rendered = json.dumps([r.to_dict() for r in results], indent=2, ensure_ascii=False)
    else:
        lines = []
        for result in results:
            state = "OK" if result.success else ("SKIP" if not result.executed else "FAIL")
            lines.append(f"[{state}] {result.plan.method}: {result.output}")
        rendered = "\n".join(lines)
    _emit(rendered, args.output)
    return 0 if all(r.success or not r.executed for r in results) else 1


def _dcsync(args: argparse.Namespace) -> int:
    from .dcsync import DCSyncExecutor
    from .kerberos import normalize_kdc

    password = _require_password(args)
    actor = args.actor or args.username
    session = LDAPSession(args.server, args.base_dn, args.username, password, allow_writes=False).connect()
    try:
        engine = DCSyncExecutor(
            session, args.base_dn, confirm=args.confirm, run=args.run,
            operator=args.operator, kdc=args.kdc or normalize_kdc(args.server),
            username=args.username, password=password,
        )
        result = engine.execute(actor, actor_sid=args.actor_sid, just_dc_user=args.just_dc_user)
        audit = engine.audit
    finally:
        session.close()
    if args.audit_log:
        Path(args.audit_log).write_text(json.dumps(audit, indent=2, ensure_ascii=False), encoding="utf-8")
    if args.format == "json":
        rendered = json.dumps(result.to_dict(), indent=2, ensure_ascii=False)
    else:
        if not result.executed:
            state = "SKIP"
        else:
            state = "OK" if result.success else "FAIL"
        rights = ", ".join(f"{k}={'yes' if v else 'no'}" for k, v in result.plan.rights.items())
        rendered = f"[{state}] {result.plan.summary}\nrights: {rights}\n{result.output}"
    _emit(rendered, args.output)
    return 0 if result.success or not result.executed else 1


def main(argv: list[str] | None = None) -> int:
    logging.basicConfig(level=logging.WARNING, format="%(levelname)s %(name)s: %(message)s")
    raw = list(sys.argv[1:] if argv is None else argv)
    no_anim = "--no-anim" in raw
    raw = [token for token in raw if token != "--no-anim"]
    parser = build_parser()
    args = parser.parse_args(raw)
    args.no_anim = bool(no_anim or getattr(args, "no_anim", False))
    dispatch = {
        "collect": _collect,
        "paths": _paths,
        "export": _export,
        "exploit": _exploit,
        "roast": _roast,
        "rbcd": _rbcd,
        "adcs": _adcs,
        "coerce": _coerce,
        "dcsync": _dcsync,
        "tools": _tools,
        "ctf": _ctf,
        "import": _import,
    }
    if args.command == "splash":
        if not splash.animate(duration=args.duration):
            splash.print_lockup()
        return 0
    if args.command == "tui":
        from .tui import run_tui
        animate = (not args.no_anim) and splash.should_animate()
        return run_tui(animate=animate, duration=args.duration)
    if args.command is None:
        if sys.stdin.isatty() and sys.stdout.isatty():
            from .tui import run_tui
            animate = (not args.no_anim) and splash.should_animate()
            return run_tui(animate=animate)
        parser.print_help()
        return 0
    if not args.no_anim:
        splash.animate()
    handler = dispatch.get(args.command)
    if handler is None:
        parser.print_help()
        return 0
    try:
        return handler(args)
    except SafetyError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
