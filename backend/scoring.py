"""Trust score calculation, verdict classification, and SVG security badge generator."""

from __future__ import annotations

from html import escape

from backend.models import DependencyItem, Finding, SandboxEvent, ScoreBreakdown, Verdict


AI_PENALTY_CAP = 30


def compute_score(
    findings: list[Finding],
    dependencies: list[DependencyItem],
    sandbox_events: list[SandboxEvent],
) -> ScoreBreakdown:
    """Compute a 0-100 trust score with bounded per-layer security penalties."""
    static_pen = 0
    dep_pen = 0
    sem_pen = 0
    sbx_pen = 0
    ai_pen = 0

    sev_weights_static = {"critical": 20, "high": 12, "medium": 5, "low": 2, "info": 0}
    sev_weights_sem = {"critical": 22, "high": 12, "medium": 5, "low": 2, "info": 0}

    static_low_pen = 0
    vuln_pen = 0
    for f in findings:
        if f.layer == "dependency" and "known-vulnerability" in f.indicators:
            # A vulnerable version is a maintenance problem, not malice: it lowers the score a
            # little, never enough on its own to make a repository look hostile.
            vuln_pen += {"critical": 4, "high": 2}.get(f.severity, 0)
        if f.layer == "static_ast":
            if f.severity == "low":
                static_low_pen += sev_weights_static["low"]
            else:
                static_pen += sev_weights_static.get(f.severity, 0)
        elif f.layer == "semantic_agent":
            sem_pen += sev_weights_sem.get(f.severity, 0)
        elif f.layer == "ai_review" and "corroborates-existing" not in f.indicators:
            ai_pen += {"critical": 15, "high": 8, "medium": 3, "low": 1}.get(f.severity, 0)
    static_pen += min(6, static_low_pen)

    for d in dependencies:
        if d.risk == "malicious":
            dep_pen += 18
        elif d.risk == "warning":
            dep_pen += 6
    dep_pen += min(10, vuln_pen)

    by_severity = {"critical": 20, "high": 12, "medium": 4, "low": 1, "info": 0}
    scored = set()
    for ev in sandbox_events:
        # Preserve all observations in the report, but do not multiply the score
        # when the same action runs under several profiles.
        key = (ev.event_type, ev.file_path, ev.line, ev.target, ev.source, ev.evasion,
               ev.blocked, ev.severity, bool(ev.canary_tokens_hit))
        if key in scored:
            continue
        scored.add(key)
        if ev.evasion:
            # Going around the instrumentation is itself strong evidence of intent.
            sbx_pen += 15
        if ev.event_type == "CANARY_EXFIL" or (ev.source == "sinkhole" and ev.canary_tokens_hit):
            sbx_pen += 35
        elif ev.event_type == "CANARY_ACCESS":
            sbx_pen += 20
        elif ev.event_type in {"SUBPROCESS_BLOCKED", "HOOK_TAMPER"}:
            sbx_pen += 20
        elif ev.event_type in {"PROCESS_EXEC", "NATIVE_CODE", "RESOURCE_LIMIT"}:
            sbx_pen += by_severity.get("critical" if ev.evasion else ev.severity, 0)
        elif ev.event_type in {"NET_CONNECT", "HTTP_REQUEST", "FILE_READ", "FILE_WRITE"} and ev.blocked:
            sbx_pen += 18
        elif ev.event_type == "NET_DNS" and ev.blocked:
            sbx_pen += 10

    static_pen = min(45, static_pen)
    dep_pen = min(30, dep_pen)
    sem_pen = min(35, sem_pen)
    sbx_pen = min(60, sbx_pen)
    # Capped so that AI findings alone can lower a verdict to LOW RISK at most: a stronger
    # verdict needs deterministic or runtime evidence.
    ai_pen = min(AI_PENALTY_CAP, ai_pen)

    overall = max(0, 100 - (static_pen + dep_pen + sem_pen + sbx_pen + ai_pen))
    # Real malware often leaves one unambiguous trace (an encoded command piped to a shell, a
    # binary behind an archive password): one critical finding from a deterministic layer is
    # enough for SUSPICIOUS. Measured on 478 real malicious packages and 864 legitimate skills
    # (STATUS.md 2.E). AI findings and known vulnerabilities never trigger it.
    if any(f.severity == "critical" and f.layer in {"static_ast", "semantic_agent", "dependency"}
           and "known-vulnerability" not in f.indicators for f in findings):
        overall = min(overall, 64)

    if overall >= 85:
        verdict: Verdict = "SAFE"
        summary = "No malicious behavior, typosquatting, or canary exfiltration detected."
    elif overall >= 65:
        verdict = "LOW RISK"
        summary = "Minor patterns flagged; review warnings before production use."
    elif overall >= 35:
        verdict = "SUSPICIOUS"
        summary = "Multiple high-risk code, dependency, or instruction anomalies detected."
    else:
        verdict = "CRITICAL THREAT"
        summary = "Active malicious vectors, canary secret theft, or supply-chain attacks intercepted."

    return ScoreBreakdown(
        overall=overall,
        verdict=verdict,
        static_penalty=static_pen,
        dependency_penalty=dep_pen,
        semantic_penalty=sem_pen,
        sandbox_penalty=sbx_pen,
        ai_penalty=ai_pen,
        summary=summary,
    )


def render_badge_svg(repo_name: str, score: int, verdict: str, partial: bool = False) -> str:
    """Render a shields.io-style SVG security badge for embedding in README.md."""
    if verdict == "SAFE":
        color = "#10b981"
    elif verdict == "LOW RISK":
        color = "#3b82f6"
    elif verdict == "SUSPICIOUS":
        color = "#f59e0b"
    else:
        color = "#ef4444"

    left_text = "GitCyber"
    right_text = escape(f"{score}/100 {verdict}" + (" (partial)" if partial else ""))
    left_width = 74
    right_width = max(110, len(right_text) * 7 + 18)
    total_width = left_width + right_width
    right_center = left_width + right_width / 2

    return f"""<svg xmlns="http://www.w3.org/2000/svg" width="{total_width}" height="22" role="img" aria-label="GitCyber: {right_text}">
  <title>GitCyber Audit ({escape(repo_name)}): {right_text}</title>
  <linearGradient id="gc-s" x2="0" y2="100%">
    <stop offset="0" stop-color="#fff" stop-opacity=".12"/>
    <stop offset="1" stop-opacity=".12"/>
  </linearGradient>
  <clipPath id="gc-r">
    <rect width="{total_width}" height="22" rx="4" fill="#fff"/>
  </clipPath>
  <g clip-path="url(#gc-r)">
    <rect width="{left_width}" height="22" fill="#0f172a"/>
    <rect x="{left_width}" width="{right_width}" height="22" fill="{color}"/>
    <rect width="{total_width}" height="22" fill="url(#gc-s)"/>
  </g>
  <g fill="#fff" text-anchor="middle" font-family="Verdana,Geneva,DejaVu Sans,sans-serif" font-size="11" font-weight="600">
    <text x="{left_width / 2}" y="15">{left_text}</text>
    <text x="{right_center}" y="15">{right_text}</text>
  </g>
</svg>"""
