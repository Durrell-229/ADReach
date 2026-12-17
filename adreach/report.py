"""Report formatters: human, JSON and Markdown."""
from __future__ import annotations

import json
from dataclasses import asdict
from typing import Any

from .graph import ADGraph, Edge


def _node_label(graph: ADGraph, dn: str) -> str:
    obj = graph.objects.get(dn)
    if not obj:
        return dn
    label = obj.label()
    if obj.kind and obj.kind != "unknown":
        return f"{label} ({obj.kind})"
    return label


def path_to_dicts(graph: ADGraph, path: list[Edge]) -> list[dict[str, Any]]:
    return [
        {
            "from": _node_label(graph, edge.source),
            "to": _node_label(graph, edge.target),
            "kind": edge.kind,
            "label": edge.label,
            "severity": edge.severity,
            "description": edge.description,
        }
        for edge in path
    ]


def find_paths(graph: ADGraph, start: str, target: str | None = None, max_depth: int = 6) -> list[list[Edge]]:
    if target:
        target_dn = graph.resolve(target)
        if not target_dn:
            return []
        result: list[list[Edge]] = []
        for path in graph.paths(start, max_depth=max_depth, max_paths=500):
            if path and path[-1].target == target_dn:
                result.append(path)
        result.sort(key=lambda p: (len(p), -sum(e.severity for e in p)))
        return result
    return graph.paths_to_high_value(start, max_depth=max_depth)


def format_human(graph: ADGraph, start: str, paths: list[list[Edge]]) -> str:
    if not paths:
        return f"No reachable path found from {start}."
    lines: list[str] = []
    for idx, path in enumerate(paths, 1):
        lines.append(f"[{idx}] {len(path)} hop(s) — severity {sum(e.severity for e in path)}")
        for edge in path:
            lines.append(
                f"  {_node_label(graph, edge.source)} --[{edge.label} ({edge.severity})]--> "
                f"{_node_label(graph, edge.target)}"
            )
            lines.append(f"      {edge.description}")
    return "\n".join(lines)


def build_report(graph: ADGraph, start: str, target: str | None, paths: list[list[Edge]]) -> dict[str, Any]:
    return {
        "tool": "ADReach",
        "version": "0.1.0",
        "source": start,
        "target": target,
        "objects": len(graph.objects),
        "high_value_objects": [
            {"dn": obj.dn, "name": obj.label(), "kind": obj.kind}
            for obj in graph.high_value_objects()
        ],
        "paths": [path_to_dicts(graph, path) for path in paths],
        "dangling_references": graph.dangling_references(),
    }


def format_json(graph: ADGraph, start: str, target: str | None, paths: list[list[Edge]]) -> str:
    return json.dumps(build_report(graph, start, target, paths), indent=2, ensure_ascii=False)


def format_markdown(graph: ADGraph, start: str, target: str | None, paths: list[list[Edge]]) -> str:
    report = build_report(graph, start, target, paths)
    lines = [
        "# ADReach — Path Report",
        "",
        f"- **Source:** `{report['source']}`",
        f"- **Target:** `{report['target'] or 'any high-value object'}`",
        f"- **Objects analyzed:** {report['objects']}",
        f"- **Paths found:** {len(report['paths'])}",
        "",
        "## Reachable paths",
        "",
    ]
    if not report["paths"]:
        lines.append("No path of escalation was found for this source within the configured depth.")
    for idx, path in enumerate(report["paths"], 1):
        severity = sum(edge["severity"] for edge in path)
        lines.append(f"### Path {idx} — {len(path)} hop(s), severity {severity}")
        lines.append("")
        for edge in path:
            lines.append(f"1. **{edge['from']}** --[{edge['label']}]--> **{edge['to']}**")
            lines.append(f"   - {edge['description']}")
        lines.append("")
    if report["dangling_references"]:
        lines.append("## Dangling references")
        lines.append("")
        for item in report["dangling_references"]:
            lines.append(f"- `{item['source']}` → `{item['reference']}` ({item['field']})")
    return "\n".join(lines)
