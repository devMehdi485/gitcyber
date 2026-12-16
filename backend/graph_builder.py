"""Mermaid.js security architecture & attack-chain graph generator."""

from __future__ import annotations

import re

from backend.models import DependencyItem, FileSummary, Finding, SandboxEvent

_BAD_LABEL_CHARS = re.compile(r'["\[\]{}()<>`;#\r\n]+')


def _clean(text: str, max_len: int = 44) -> str:
    cleaned = _BAD_LABEL_CHARS.sub(" ", text).strip()
    cleaned = re.sub(r"\s+", " ", cleaned)
    if len(cleaned) > max_len:
        cleaned = cleaned[: max_len - 3] + "..."
    return cleaned or "node"


def build_security_graph(
    repo_name: str,
    files: list[FileSummary],
    findings: list[Finding],
    dependencies: list[DependencyItem],
    sandbox_events: list[SandboxEvent],
    import_edges: list[tuple[str, str]],
) -> str:
    """Build a valid Mermaid.js flowchart LR visualizing safe components and attack chains."""
    lines: list[str] = [
        "flowchart LR",
        "    classDef root fill:#0f172a,stroke:#06b6d4,stroke-width:2px,color:#e0f2fe",
        "    classDef safe fill:#064e3b,stroke:#10b981,stroke-width:1.5px,color:#ecfdf5",
        "    classDef warning fill:#78350f,stroke:#f59e0b,stroke-width:2px,color:#fef3c7",
        "    classDef malicious fill:#7f1d1d,stroke:#ef4444,stroke-width:2.5px,color:#fee2e2",
        "    classDef canary fill:#581c87,stroke:#c084fc,stroke-width:2px,color:#f3e8ff",
        "    classDef blocked fill:#450a0a,stroke:#f87171,stroke-width:2px,stroke-dasharray:5 5,color:#fecaca",
        f'    repo_root["Repo: {_clean(repo_name, 40)}"]:::root',
    ]

    node_ids: dict[str, str] = {}
    counter = 0

    def _get_id(prefix: str, key: str) -> str:
        nonlocal counter
        map_key = f"{prefix}:{key}"
        if map_key not in node_ids:
            counter += 1
            node_ids[map_key] = f"{prefix}_{counter}"
        return node_ids[map_key]

    edge_set: set[str] = set()

    def _add_edge(stmt: str) -> None:
        if stmt not in edge_set:
            edge_set.add(stmt)
            lines.append(f"    {stmt}")

    # Determine which files to display individually (all non-safe + files in import graph + up to 8 safe files)
    import_participants = {src for src, _ in import_edges} | {dst for _, dst in import_edges}
    risky_files = [f for f in files if f.risk in {"malicious", "warning"} or f.path in import_participants]
    safe_leaves = [f for f in files if f not in risky_files]

    displayed_files = risky_files + safe_leaves[:8]
    omitted_safe_count = max(0, len(safe_leaves) - 8)

    file_node_map: dict[str, str] = {}
    for fs in displayed_files:
        nid = _get_id("f", fs.path)
        file_node_map[fs.path] = nid
        label = _clean(fs.path, 38)
        if fs.finding_count > 0:
            label = f"{label} - {fs.finding_count} alerts"
        lines.append(f'    {nid}["{label}"]:::{fs.risk}')

    if omitted_safe_count > 0:
        safe_group_id = _get_id("safe_grp", "clean")
        lines.append(f'    {safe_group_id}["+{omitted_safe_count} verified clean files"]:::safe')
        _add_edge(f"repo_root --> {safe_group_id}")

    # Connect root to top-level / unimported files
    imported_targets = {dst for _, dst in import_edges if src_in_map(dst, file_node_map)}
    for fs in displayed_files:
        nid = file_node_map[fs.path]
        if fs.path not in imported_targets:
            _add_edge(f"repo_root --> {nid}")

    # Import chains
    for src, dst in import_edges:
        if src in file_node_map and dst in file_node_map:
            _add_edge(f"{file_node_map[src]} -->|imports| {file_node_map[dst]}")

    # Typosquatted / malicious dependencies
    for dep in dependencies:
        if dep.risk == "safe":
            continue
        src_id = file_node_map.get(dep.source_file, "repo_root")
        did = _get_id("dep", f"{dep.ecosystem}:{dep.name}")
        cls = "malicious" if dep.risk == "malicious" else "warning"
        tag = f"typosquat of {dep.typosquat_of}" if dep.typosquat_of else "untrusted source"
        lines.append(f'    {did}["Pkg: {_clean(dep.name, 26)} ({_clean(tag, 26)})"]:::{cls}')
        _add_edge(f"{src_id} -->|supply-chain| {did}")

    # Canary honeypot traps & blocked runtime exfiltration
    for ev in sandbox_events:
        src_id = file_node_map.get(ev.file_path or "", "repo_root")
        if ev.event_type == "CANARY_ACCESS":
            cid = _get_id("canary", ev.target)
            short_t = ev.target.replace("\\", "/").split("/")[-1]
            lines.append(f'    {cid}["Canary Trap: {_clean(short_t, 28)}"]:::canary')
            _add_edge(f"{src_id} -.->|READ CANARY| {cid}")
        elif ev.event_type == "PROCESS_EXEC" and not ev.blocked:
            if ev.severity not in {"critical", "high"} and not ev.evasion:
                continue
            xid = _get_id("exec", ev.target)
            lines.append(f'    {xid}["Exec: {_clean(ev.target, 32)}"]:::blocked')
            _add_edge(f"{src_id} ==>|{'EVASIVE EXEC' if ev.evasion else 'SPAWNED'}| {xid}")
        elif ev.blocked:
            bid = _get_id("blk", f"{ev.event_type}:{ev.target}")
            lines.append(f'    {bid}["Blocked: {_clean(ev.target, 32)}"]:::blocked')
            action = "BLOCKED EXFIL" if ev.event_type == "CANARY_EXFIL" else f"BLOCKED {ev.event_type}"
            _add_edge(f"{src_id} ==x|{_clean(action, 24)}| {bid}")

    # Semantic agent prompt injections
    agent_target_added = False
    for f in findings:
        if f.layer == "semantic_agent" and f.severity in {"critical", "high"}:
            src_id = file_node_map.get(f.file_path, "repo_root")
            aid = _get_id("agent", "llm_agent")
            if not agent_target_added:
                lines.append('    ' + aid + '["AI Coding Agent Context"]:::blocked')
                agent_target_added = True
            _add_edge(f"{src_id} -.->|PROMPT INJECTION| {aid}")

    return "\n".join(lines)


def src_in_map(path: str, file_node_map: dict[str, str]) -> bool:
    return path in file_node_map
