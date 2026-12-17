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
from .graph import ADGraph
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
    parser.print_help()
    return 1


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
