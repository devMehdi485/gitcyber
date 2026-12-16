/* GitCyber Cyber-Lab Frontend Controller */

const I18N = {
  fr: {
    hero_title: 'Détonnez n\'importe quel dépôt GitHub avant <span class="text-cyan-400 font-mono">git clone</span>',
    hero_subtitle:
      "Le « GitDiagram » de la cybersécurité : analyse AST récursive, audit supply-chain, inspection des instructions d'agents (SKILL.md / MCP) et exécution dans un bac à sable canari avec blocage réseau en direct.",
    scan_btn: "Détoner & Auditer",
    opt_sandbox: "Détonation Canary Sandbox (hooks socket & open)",
    opt_registry: "Registres PyPI / npm et vulnérabilités (OSV) en direct",
    demo_heading: "Scénarios de détonation intégrés (1 clic)",
    kpi_ast: "AST Statique",
    kpi_deps: "Supply-Chain",
    kpi_agent: "Audit Agent",
    kpi_sandbox: "Canary Sandbox",
    kpi_ai: "Revue IA",
    graph_title: "Graphe d'Architecture Sécuritaire & Chaîne d'Attaque (Mermaid.js)",
  },
  en: {
    hero_title: 'Detonate any GitHub repo before running <span class="text-cyan-400 font-mono">git clone</span>',
    hero_subtitle:
      "The GitDiagram of Cybersecurity: recursive AST & obfuscation decoding, supply-chain typosquatting audit, AI agent instruction inspection (SKILL.md / MCP), and live Canary Sandbox detonation.",
    scan_btn: "Detonate & Audit",
    opt_sandbox: "Canary Sandbox Detonation (socket & open hooks)",
    opt_registry: "Live PyPI / npm registry & OSV vulnerability check",
    demo_heading: "Built-in Detonation Scenarios (1-click)",
    kpi_ast: "Static AST",
    kpi_deps: "Supply-Chain",
    kpi_agent: "Agent Audit",
    kpi_sandbox: "Canary Sandbox",
    kpi_ai: "AI Review",
    graph_title: "Security Architecture & Attack-Chain Graph (Mermaid.js)",
  },
};

let currentLang = "fr";
let currentReport = null;
let currentZoom = 1.0;
let activeEventSource = null;

if (window.mermaid) {
  window.mermaid.initialize({
    startOnLoad: false,
    theme: "dark",
    // "strict": labels are sanitized and click callbacks disabled (defense in depth; the
    // server already strips markup from every label).
    securityLevel: "strict",
    flowchart: { curve: "basis", htmlLabels: true },
  });
}

function escapeHtml(str) {
  return String(str ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function applyLanguage(lang) {
  currentLang = lang;
  const dict = I18N[lang] || I18N.fr;
  document.querySelectorAll("[data-i18n]").forEach((el) => {
    const key = el.getAttribute("data-i18n");
    if (dict[key]) {
      el.innerHTML = dict[key];
    }
  });
  loadDemos();
}

function showError(msg) {
  const banner = document.getElementById("error-banner");
  document.getElementById("error-text").textContent = msg;
  banner.classList.remove("hidden");
}

function hideError() {
  document.getElementById("error-banner").classList.add("hidden");
}

function updateProgress(stage, percent, message) {
  const panel = document.getElementById("progress-panel");
  panel.classList.remove("hidden");
  document.getElementById("progress-stage-text").textContent = message;
  document.getElementById("progress-pct").textContent = `${percent}%`;
  document.getElementById("progress-bar").style.width = `${percent}%`;

  const order = ["ingestion", "static_ast", "dependencies", "semantic", "ai_review", "sandbox", "graph"];
  const curIdx = order.indexOf(stage);
  document.querySelectorAll(".stage-pill").forEach((pill) => {
    const pStage = pill.getAttribute("data-stage");
    const pIdx = order.indexOf(pStage);
    pill.classList.remove("active", "done");
    if (stage === "complete" || pIdx < curIdx) {
      pill.classList.add("done");
    } else if (pIdx === curIdx) {
      pill.classList.add("active");
    }
  });
}

async function loadDemos() {
  const grid = document.getElementById("demo-grid");
  try {
    const res = await fetch("/api/demos");
    const demos = await res.json();
    grid.innerHTML = demos
      .map((d) => {
        const isSafe = d.expected_verdict === "SAFE";
        const badgeCls = isSafe
          ? "bg-emerald-500/15 text-emerald-300 border-emerald-500/40"
          : "bg-red-500/15 text-red-300 border-red-500/40";
        const desc = currentLang === "fr" ? d.description_fr : d.description_en;
        return `
          <button type="button" data-slug="${escapeHtml(d.repo_slug)}" class="demo-card text-left rounded-xl border border-slate-800 hover:border-cyan-500/60 bg-[#070b14] p-3.5 transition group cursor-pointer flex flex-col justify-between gap-2">
            <div>
              <div class="flex items-center justify-between gap-2 mb-1.5">
                <span class="text-[10px] font-bold px-2 py-0.5 rounded border ${badgeCls}">${escapeHtml(d.expected_verdict)}</span>
                <span class="text-[10px] font-mono text-slate-500 group-hover:text-cyan-400 transition">Run →</span>
              </div>
              <div class="font-semibold text-xs text-white group-hover:text-cyan-300 transition">${escapeHtml(d.title)}</div>
              <p class="text-[11px] text-slate-400 mt-1 line-clamp-2">${escapeHtml(desc)}</p>
            </div>
            <div class="flex flex-wrap gap-1 pt-1">
              ${d.tags.slice(0, 3).map((t) => `<span class="text-[10px] font-mono px-1.5 py-0.5 rounded bg-slate-900 text-slate-400 border border-slate-800">${escapeHtml(t)}</span>`).join("")}
            </div>
          </button>
        `;
      })
      .join("");

    grid.querySelectorAll(".demo-card").forEach((btn) => {
      btn.addEventListener("click", () => {
        const slug = btn.getAttribute("data-slug");
        document.getElementById("repo-input").value = slug;
        startScan(slug);
      });
    });
  } catch (err) {
    console.error("Failed to load demos", err);
  }
}

function startScan(overrideUrl) {
  hideError();
  if (activeEventSource) {
    activeEventSource.close();
    activeEventSource = null;
  }

  const repoUrl = (overrideUrl ?? document.getElementById("repo-input").value).trim();
  if (!repoUrl) return;

  const enableSandbox = document.getElementById("opt-sandbox").checked;
  const enableRegistry = document.getElementById("opt-registry").checked;

  document.getElementById("results-section").classList.add("hidden");
  updateProgress("ingestion", 5, `Connecting to GitCyber engine for ${repoUrl}...`);

  const params = new URLSearchParams({
    repo_url: repoUrl,
    enable_sandbox: String(enableSandbox),
    enable_live_registry: String(enableRegistry),
    enable_llm: "true",
  });

  const es = new EventSource(`/api/scan/stream?${params.toString()}`);
  activeEventSource = es;

  es.addEventListener("progress", (evt) => {
    const data = JSON.parse(evt.data);
    updateProgress(data.stage, data.percent, data.message);
  });

  es.addEventListener("complete", (evt) => {
    es.close();
    activeEventSource = null;
    const report = JSON.parse(evt.data);
    updateProgress("complete", 100, "Audit complete.");
    setTimeout(() => {
      document.getElementById("progress-panel").classList.add("hidden");
      renderReport(report);
    }, 250);
  });

  es.addEventListener("error", (evt) => {
    es.close();
    activeEventSource = null;
    if (evt.data) {
      const errData = JSON.parse(evt.data);
      document.getElementById("progress-panel").classList.add("hidden");
      showError(errData.message || "Scan failed.");
    } else {
      // Fallback to POST /api/scan if SSE stream interrupted
      fallbackPostScan(repoUrl, enableSandbox, enableRegistry);
    }
  });
}

async function fallbackPostScan(repoUrl, enableSandbox, enableRegistry) {
  try {
    const resp = await fetch("/api/scan", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        repo_url: repoUrl,
        enable_sandbox: enableSandbox,
        enable_live_registry: enableRegistry,
      }),
    });
    const data = await resp.json();
    document.getElementById("progress-panel").classList.add("hidden");
    if (!resp.ok) {
      showError(data.detail || "Scan failed.");
      return;
    }
    renderReport(data);
  } catch (err) {
    document.getElementById("progress-panel").classList.add("hidden");
    showError(`Network error: ${err.message}`);
  }
}

function severityBadge(sev) {
  const map = {
    critical: "bg-red-500/20 text-red-300 border-red-500/40",
    high: "bg-orange-500/20 text-orange-300 border-orange-500/40",
    medium: "bg-amber-500/20 text-amber-300 border-amber-500/40",
    low: "bg-blue-500/20 text-blue-300 border-blue-500/40",
    info: "bg-slate-700/40 text-slate-300 border-slate-600",
  };
  return `<span class="px-2 py-0.5 rounded text-[10px] font-bold uppercase border ${map[sev] || map.info}">${escapeHtml(sev)}</span>`;
}

async function renderMermaidGraph(code) {
  const container = document.getElementById("mermaid-canvas");
  currentZoom = 1.0;
  container.style.transform = "scale(1)";

  if (!window.mermaid) {
    container.innerHTML = `<pre class="text-xs font-mono text-slate-300 p-4">${escapeHtml(code)}</pre>`;
    return;
  }

  try {
    const id = "gc_graph_" + Date.now();
    const { svg } = await window.mermaid.render(id, code);
    container.innerHTML = svg;
  } catch (err) {
    console.warn("Mermaid render fallback:", err);
    container.innerHTML = `<pre class="text-xs font-mono text-amber-300 p-4">${escapeHtml(code)}</pre>`;
  }
}

function renderReport(report) {
  currentReport = report;
  document.getElementById("results-section").classList.remove("hidden");

  // Score Gauge & Verdict
  const score = report.score.overall;
  const verdict = report.score.verdict;
  const circumference = 263.89;
  const offset = circumference * (1 - score / 100);
  const ring = document.getElementById("score-ring");
  ring.style.strokeDashoffset = String(offset);

  const colorMap = {
    SAFE: ["#10b981", "bg-emerald-500/15 text-emerald-300 border-emerald-500/40"],
    "LOW RISK": ["#3b82f6", "bg-blue-500/15 text-blue-300 border-blue-500/40"],
    SUSPICIOUS: ["#f59e0b", "bg-amber-500/15 text-amber-300 border-amber-500/40"],
    "CRITICAL THREAT": ["#ef4444", "bg-red-500/15 text-red-300 border-red-500/40"],
  };
  const [strokeHex, pillCls] = colorMap[verdict] || colorMap.SUSPICIOUS;
  ring.setAttribute("stroke", strokeHex);

  document.getElementById("score-value").textContent = String(score);
  const pill = document.getElementById("verdict-pill");
  pill.className = `inline-block px-2.5 py-1 rounded-md text-xs font-extrabold tracking-wider uppercase border ${pillCls}`;
  pill.textContent = verdict;

  document.getElementById("repo-title").textContent = report.repo_name;
  const cov = report.coverage || { complete: true };
  const commit = report.commit_sha ? ` @${report.commit_sha.slice(0, 7)}` : "";
  const filesText = cov.complete
    ? `${report.files_scanned} files`
    : `${cov.fetched_files}/${cov.eligible_files} files (PARTIAL)`;
  document.getElementById("repo-meta").textContent = `${filesText} • branch:${report.branch}${commit} • ${report.duration_ms}ms`;
  const summaryEl = document.getElementById("score-summary");
  summaryEl.textContent = report.score.summary;
  summaryEl.classList.toggle("text-amber-300", !cov.complete);
  summaryEl.classList.toggle("text-slate-300", !!cov.complete);

  document.getElementById("kpi-static").textContent = `-${report.score.static_penalty}`;
  document.getElementById("kpi-deps").textContent = `-${report.score.dependency_penalty}`;
  document.getElementById("kpi-semantic").textContent = `-${report.score.semantic_penalty}`;
  document.getElementById("kpi-sandbox").textContent = `-${report.score.sandbox_penalty}`;
  const ai = report.ai_review || { status: "disabled" };
  document.getElementById("kpi-ai").textContent = ai.status === "completed" ? `-${report.score.ai_penalty || 0}` : "—";
  document.getElementById("kpi-ai-status").textContent = ai.status === "completed" ? "penalty (max 30)" : AI_STATUS[ai.status] || ai.status;

  // Tab Counts
  const agentFindings = report.findings.filter((f) => f.layer === "semantic_agent");
  document.getElementById("cnt-sandbox").textContent = String(report.sandbox_events.length);
  document.getElementById("cnt-findings").textContent = String(report.findings.length);
  document.getElementById("cnt-deps").textContent = String(report.dependencies.length);
  document.getElementById("cnt-agent").textContent = String(agentFindings.length);
  document.getElementById("cnt-files").textContent = String(report.files.length);
  const aiFindings = report.findings.filter((f) => f.layer === "ai_review");
  document.getElementById("cnt-ai").textContent = String(aiFindings.length);

  renderMermaidGraph(report.mermaid_code);
  renderSandboxTab(report);
  renderFindingsTab(report.findings);
  renderDepsTab(report.dependencies);
  renderAgentTab(agentFindings);
  renderAiTab(report, aiFindings);
  renderFilesTab(report.files);
  renderBadgeTab(report);
}

function renderSandboxTab(report) {
  const el = document.getElementById("tab-sandbox");
  const execList = report.sandbox_executed_files.length
    ? report.sandbox_executed_files.map((f) => `<code class="px-1.5 py-0.5 rounded bg-slate-800 text-cyan-300">${escapeHtml(f)}</code>`).join(" ")
    : '<span class="text-slate-500">None</span>';

  const backendLabels = {
    docker: ["Docker isolated (no external network · read-only root · unprivileged uid)", "text-emerald-300 border-emerald-500/40"],
    local: ["Local hooks only (dev mode, NOT isolated)", "text-amber-300 border-amber-500/40"],
    unavailable: ["Skipped: Docker or requested runtime unavailable", "text-amber-300 border-amber-500/40"],
    disabled: ["Disabled", "text-slate-400 border-slate-700"],
  };
  const [backendText, backendCls] = backendLabels[report.sandbox_backend] || backendLabels.disabled;
  const notices = (report.findings || [])
    .filter((f) => f.layer === "canary_sandbox" && f.indicators?.includes("sandbox-status"))
    .map((f) => `<div class="w-full text-amber-300"><strong>${escapeHtml(f.title)}</strong> ${escapeHtml(f.description)}</div>`)
    .join("");

  const header = `
    <div class="rounded-xl bg-[#050810] border border-slate-800 p-3.5 flex flex-wrap items-center justify-between gap-2 text-xs font-mono">
      <div class="w-full"><span class="text-slate-400">Sandbox backend:</span> <span class="px-1.5 py-0.5 rounded border ${backendCls}">${escapeHtml(backendText)}</span></div>
      ${notices}
      <div><span class="text-slate-400">Detonated targets:</span> ${execList}</div>
      <div class="text-slate-400">Blocked syscalls: <strong class="text-red-400">${report.stats.blocked_syscalls || 0}</strong> • Canary hits: <strong class="text-purple-400">${report.stats.canary_hits || 0}</strong></div>
    </div>
  `;

  if (report.sandbox_backend === "unavailable" || report.sandbox_backend === "disabled") {
    el.innerHTML = header + `<div class="rounded-xl border border-amber-500/30 bg-amber-950/20 p-5 text-sm text-amber-300">No runtime detonation was performed for this scan. ${
      report.sandbox_backend === "unavailable"
        ? "The requested Docker environment was unavailable."
        : "The Canary Sandbox was disabled for this scan."
    } Results come from the static, dependency and semantic layers only.</div>`;
    return;
  }

  if (!report.sandbox_events.length) {
    el.innerHTML = notices ? header : header + `<div class="rounded-xl border border-emerald-500/30 bg-emerald-950/20 p-5 text-sm text-emerald-300">Zero malicious syscalls, canary accesses, or outbound network attempts recorded during sandbox detonation.</div>`;
    return;
  }

  const rows = report.sandbox_events
    .map((ev) => {
      const tag = ev.event_type === "CANARY_ACCESS"
        ? '<span class="px-2 py-0.5 rounded bg-purple-500/20 text-purple-300 border border-purple-500/40 text-[10px] font-bold">CANARY HIT</span>'
        : ev.blocked
        ? '<span class="px-2 py-0.5 rounded bg-red-500/20 text-red-300 border border-red-500/40 text-[10px] font-bold">BLOCKED</span>'
        : '<span class="px-2 py-0.5 rounded bg-slate-800 text-slate-300 text-[10px] font-bold">OBSERVED</span>';

      const origin = ev.source === "sinkhole"
        ? '<span class="px-2 py-0.5 rounded bg-cyan-500/15 text-cyan-300 text-[10px] font-bold">SINKHOLE</span>'
        : ev.source === "kernel"
        ? '<span class="px-2 py-0.5 rounded bg-sky-500/15 text-sky-300 border border-sky-500/40 text-[10px] font-bold" title="Observed by the syscall trace, outside the detonated process">KERNEL</span>'
        : "";
      const evasion = ev.evasion
        ? '<span class="px-2 py-0.5 rounded bg-orange-500/20 text-orange-300 border border-orange-500/50 text-[10px] font-bold" title="The Python instrumentation never reported this: the code went around it">EVASION</span>'
        : "";

      const tokens = ev.canary_tokens_hit?.length
        ? `<div class="mt-2 flex flex-wrap gap-1.5">${ev.canary_tokens_hit.map((t) => `<span class="text-[10px] font-mono px-2 py-0.5 rounded bg-purple-950/70 border border-purple-500/40 text-purple-200">Canary: ${escapeHtml(t)}</span>`).join("")}</div>`
        : "";

      const stack = ev.stack?.length
        ? `<details class="mt-2 text-[11px] font-mono text-slate-400"><summary class="cursor-pointer hover:text-cyan-300">Call stack (${ev.stack.length} frames)</summary><pre class="mt-1 p-2 rounded bg-black/50 overflow-x-auto">${escapeHtml(ev.stack.join("\n"))}</pre></details>`
        : "";

      return `
        <div class="rounded-xl border border-slate-800 bg-[#050810] p-4 font-mono text-xs space-y-1.5">
          <div class="flex flex-wrap items-center justify-between gap-2">
            <div class="flex items-center gap-2">
              ${tag}${origin}${evasion}
              <span class="text-slate-400">${escapeHtml(ev.variant || "default")}</span>
              <span class="font-bold text-white">${escapeHtml(ev.event_type)}</span>
              <span class="text-cyan-400">${escapeHtml(ev.file_path || "<runtime>")}${ev.line ? ":" + ev.line : ""}</span>
            </div>
            <span class="text-slate-400">Target: <span class="text-red-300">${escapeHtml(ev.target)}</span></span>
          </div>
          <p class="text-slate-300 font-sans text-xs">${escapeHtml(ev.detail)}</p>
          ${ev.source === "sinkhole" && ev.excerpt ? `<pre class="mt-2 p-2 bg-black/40 whitespace-pre-wrap break-all">${escapeHtml(ev.excerpt)}</pre>` : ""}
          ${tokens}
          ${stack}
        </div>
      `;
    })
    .join("");

  el.innerHTML = header + `<div class="space-y-3">${rows}</div>`;
}

function renderFindingsTab(findings) {
  const el = document.getElementById("tab-findings");
  if (!findings.length) {
    el.innerHTML = `<div class="rounded-xl border border-emerald-500/30 bg-emerald-950/20 p-5 text-sm text-emerald-300">No security findings detected across static AST, supply-chain, agent instructions, or sandbox layers.</div>`;
    return;
  }

  el.innerHTML = findings.map(findingCard).join("");
}

function findingCard(f) {
      const decodedHtml = f.decoded_payload
        ? `<div class="mt-2.5 rounded-lg border border-amber-500/40 bg-amber-950/25 p-3">
             <div class="text-[10px] font-bold uppercase tracking-wider text-amber-300 mb-1">Decoded Obfuscated Payload</div>
             <pre class="text-[11px] font-mono text-amber-100 overflow-x-auto whitespace-pre-wrap">${escapeHtml(f.decoded_payload)}</pre>
           </div>`
        : "";

      const snippetHtml = f.code_snippet
        ? `<pre class="mt-2 p-2.5 rounded-lg bg-black/60 border border-slate-800 text-[11px] font-mono text-slate-300 overflow-x-auto">${escapeHtml(f.code_snippet)}</pre>`
        : "";

      return `
        <div class="rounded-xl border border-slate-800 bg-[#070b14] p-4 space-y-1.5">
          <div class="flex flex-wrap items-center justify-between gap-2">
            <div class="flex items-center gap-2">
              ${severityBadge(f.severity)}
              <span class="text-[10px] font-mono px-2 py-0.5 rounded bg-slate-800 text-slate-300">${escapeHtml(f.layer)}</span>
              ${f.cwe ? `<span class="text-[10px] font-mono text-slate-500">${escapeHtml(f.cwe)}</span>` : ""}
              ${(f.indicators || []).includes("confirmed-by-sandbox") ? `<span class="text-[10px] font-mono px-2 py-0.5 rounded border border-red-500/40 text-red-300">confirmed by sandbox</span>` : ""}
              ${(f.indicators || []).includes("corroborates-existing") ? `<span class="text-[10px] font-mono px-2 py-0.5 rounded border border-slate-600 text-slate-400">also found by another layer (no extra penalty)</span>` : ""}
            </div>
            <span class="font-mono text-xs text-cyan-400">${escapeHtml(f.file_path)}${f.line ? ":" + f.line : ""}</span>
          </div>
          <h4 class="font-semibold text-sm text-white">${escapeHtml(f.title)}</h4>
          <p class="text-xs text-slate-400">${escapeHtml(f.description)}</p>
          ${snippetHtml}
          ${decodedHtml}
        </div>
      `;
}

const AI_STATUS = {
  disabled: "disabled",
  no_provider: "no API key",
  completed: "completed",
  incomplete: "no answer",
  failed: "failed",
};

function renderAiTab(report, aiFindings) {
  const el = document.getElementById("tab-ai");
  const ai = report.ai_review || { status: "disabled" };
  const statusCls = ai.status === "completed" ? "text-emerald-300 border-emerald-500/40" : "text-amber-300 border-amber-500/40";
  const stat = (label, value) => `<div><span class="text-slate-500">${label}:</span> <span class="text-slate-200">${escapeHtml(String(value))}</span></div>`;
  const header = `
    <div class="rounded-xl bg-[#050810] border border-slate-800 p-3.5 space-y-2 text-xs font-mono">
      <div class="flex flex-wrap items-center gap-2">
        <span class="text-slate-400">AI reviewer:</span>
        <span class="px-1.5 py-0.5 rounded border ${statusCls}">${escapeHtml(AI_STATUS[ai.status] || ai.status)}</span>
        ${ai.provider ? `<span class="text-slate-400">${escapeHtml(ai.provider)} · ${escapeHtml(ai.model || "")}</span>` : ""}
      </div>
      ${ai.note ? `<div class="text-amber-300">${escapeHtml(ai.note)}</div>` : ""}
      <div class="flex flex-wrap gap-x-5 gap-y-1">
        ${stat("Steps", ai.steps || 0)}${stat("Tool calls", ai.tool_calls || 0)}
        ${stat("Tokens in/out", `${ai.input_tokens || 0}/${ai.output_tokens || 0}`)}
        ${stat("Accepted", ai.findings_accepted || 0)}${stat("Rejected", ai.findings_rejected || 0)}
        ${stat("Confirmed by sandbox", (ai.confirmed_findings || []).length)}
      </div>
      ${(ai.detonation_requests || []).length
        ? `<div><span class="text-slate-400">Extra sandbox targets requested:</span> ${ai.detonation_requests.map((p) => `<code class="px-1.5 py-0.5 rounded bg-slate-800 text-cyan-300">${escapeHtml(p)}</code>`).join(" ")}</div>`
        : ""}
      <div class="text-[11px] text-slate-500 font-sans">The AI can only add findings, each backed by text verified in the file; it cannot clear or downgrade anything, and its penalty is capped at 30 points.</div>
    </div>`;
  const chain = ai.attack_chain
    ? `<div class="rounded-xl border border-purple-500/30 bg-purple-950/20 p-4 space-y-1.5">
         <div class="text-[10px] font-bold uppercase tracking-wider text-purple-300">Attack chain (AI-written summary of the verified evidence)</div>
         <p class="text-xs text-slate-200 leading-relaxed">${escapeHtml(ai.attack_chain)}</p>
       </div>`
    : "";
  const list = aiFindings.length
    ? aiFindings.map(findingCard).join("")
    : `<div class="rounded-xl border border-slate-800 bg-[#070b14] p-4 text-xs text-slate-400">${ai.status === "completed" ? "The AI reviewer reported nothing beyond the other layers." : "No AI findings."}</div>`;
  const rejected = (ai.rejections || []).length
    ? `<details class="rounded-xl border border-slate-800 bg-[#070b14] p-3 text-xs text-slate-400">
         <summary class="cursor-pointer">Discarded AI claims (${ai.rejections.length})</summary>
         <ul class="mt-2 space-y-1 font-mono">${ai.rejections.map((r) => `<li>${escapeHtml(r)}</li>`).join("")}</ul>
       </details>`
    : "";
  el.innerHTML = header + chain + list + rejected;
}

function renderDepsTab(deps) {
  const el = document.getElementById("tab-deps");
  if (!deps.length) {
    el.innerHTML = `<div class="text-sm text-slate-400">No dependency manifests (requirements.txt, pyproject.toml, package.json) or lockfiles found in this repository.</div>`;
    return;
  }

  const rows = deps
    .map((d) => {
      const riskCls =
        d.risk === "malicious"
          ? "bg-red-500/20 text-red-300 border-red-500/40"
          : d.risk === "warning"
          ? "bg-amber-500/20 text-amber-300 border-amber-500/40"
          : "bg-emerald-500/15 text-emerald-300 border-emerald-500/40";
      const notes = [];
      if (d.typosquat_of) {
        notes.push(`<span class="${d.risk === "malicious" ? "text-red-300 font-semibold" : "text-amber-300"}">Looks like <code>${escapeHtml(d.typosquat_of)}</code> (dist=${escapeHtml(String(d.edit_distance))})</span>`);
      }
      const reasons = (d.reasons || []).filter((r) => !r.startsWith("Possible typosquatting"));
      if (reasons.length) notes.push(`<span class="text-amber-300">${escapeHtml(reasons.join("; "))}</span>`);
      const vulns = d.vulnerabilities || [];
      if (vulns.length) {
        const shown = vulns.slice(0, 4).map((v) => `<code>${escapeHtml(v)}</code>`).join(", ");
        notes.push(`<span class="text-orange-300">${vulns.length} known advisor${vulns.length === 1 ? "y" : "ies"}: ${shown}${vulns.length > 4 ? "…" : ""}</span>`);
      }
      const typo = notes.length ? notes.join("<br>") : `<span class="text-slate-500">Clean</span>`;
      const installed =
        d.version && d.version !== d.version_spec && d.version_spec !== "==" + d.version
          ? ` <span class="text-slate-500">→ ${escapeHtml(d.version)}</span>`
          : "";
      const transitive = d.direct === false ? ` <span class="text-[10px] uppercase text-slate-500">transitive</span>` : "";

      return `
        <tr class="border-b border-slate-800/80 hover:bg-slate-800/30">
          <td class="py-2.5 px-3 font-mono text-xs text-white">${escapeHtml(d.name)}${transitive}</td>
          <td class="py-2.5 px-3 font-mono text-xs text-slate-400">${escapeHtml(d.version_spec)}${installed}</td>
          <td class="py-2.5 px-3 font-mono text-xs uppercase text-slate-400">${escapeHtml(d.ecosystem)}</td>
          <td class="py-2.5 px-3 font-mono text-xs text-cyan-400">${escapeHtml(d.source_file)}</td>
          <td class="py-2.5 px-3"><span class="px-2 py-0.5 rounded text-[10px] font-bold uppercase border ${riskCls}">${escapeHtml(d.risk)}</span></td>
          <td class="py-2.5 px-3 text-xs">${typo}</td>
        </tr>
      `;
    })
    .join("");

  el.innerHTML = `
    <div class="overflow-x-auto rounded-xl border border-slate-800">
      <table class="w-full text-left border-collapse">
        <thead class="bg-[#080d18] text-[11px] uppercase tracking-wider text-slate-400 border-b border-slate-800">
          <tr>
            <th class="py-2.5 px-3">Package</th>
            <th class="py-2.5 px-3">Version / Source</th>
            <th class="py-2.5 px-3">Ecosystem</th>
            <th class="py-2.5 px-3">Manifest</th>
            <th class="py-2.5 px-3">Risk</th>
            <th class="py-2.5 px-3">Analysis</th>
          </tr>
        </thead>
        <tbody>${rows}</tbody>
      </table>
    </div>
  `;
}

function renderAgentTab(agentFindings) {
  const el = document.getElementById("tab-agent");
  if (!agentFindings.length) {
    el.innerHTML = `<div class="rounded-xl border border-emerald-500/30 bg-emerald-950/20 p-5 text-sm text-emerald-300">No prompt injections, hidden HTML directives, or rogue MCP server commands detected in agent documentation.</div>`;
    return;
  }
  el.innerHTML = agentFindings
    .map(
      (f) => `
      <div class="rounded-xl border border-red-500/30 bg-[#070b14] p-4 space-y-2">
        <div class="flex items-center justify-between">
          <div class="flex items-center gap-2">${severityBadge(f.severity)} <span class="font-semibold text-sm text-white">${escapeHtml(f.title)}</span></div>
          <span class="font-mono text-xs text-cyan-400">${escapeHtml(f.file_path)}${f.line ? ":" + f.line : ""}</span>
        </div>
        <p class="text-xs text-slate-300">${escapeHtml(f.description)}</p>
        ${f.decoded_payload ? `<pre class="p-3 rounded bg-black/70 border border-red-500/30 text-xs font-mono text-red-200 whitespace-pre-wrap">${escapeHtml(f.decoded_payload)}</pre>` : ""}
        ${f.code_snippet ? `<pre class="p-2.5 rounded bg-black/50 text-xs font-mono text-slate-300 overflow-x-auto">${escapeHtml(f.code_snippet)}</pre>` : ""}
      </div>
    `
    )
    .join("");
}

function renderFilesTab(files) {
  const listEl = document.getElementById("file-tree-list");
  listEl.innerHTML = files
    .map((f, idx) => {
      const dot =
        f.risk === "malicious"
          ? "bg-red-500"
          : f.risk === "warning"
          ? "bg-amber-400"
          : "bg-emerald-500";
      return `
        <button type="button" data-fidx="${idx}" class="file-tree-item w-full text-left px-3 py-2 rounded-lg hover:bg-slate-800/70 flex items-center justify-between gap-2 text-xs font-mono cursor-pointer transition">
          <span class="flex items-center gap-2 truncate text-slate-200">
            <span class="w-2 h-2 rounded-full shrink-0 ${dot}"></span>
            <span class="truncate">${escapeHtml(f.path)}</span>
          </span>
          ${f.finding_count ? `<span class="px-1.5 py-0.5 rounded bg-red-500/20 text-red-300 text-[10px]">${f.finding_count}</span>` : ""}
        </button>
      `;
    })
    .join("");

  const selectFile = (idx) => {
    const file = files[idx];
    if (!file) return;
    document.getElementById("file-viewer-header").innerHTML = `
      <span>${escapeHtml(file.path)} <span class="text-slate-500">(${escapeHtml(file.language)} • ${file.size}B)</span></span>
      <span class="text-slate-400">${file.finding_count} alerts</span>
    `;
    const flaggedSet = new Set(file.flagged_lines || []);
    const codeLines = file.content
      .split("\n")
      .map((line, i) => {
        const ln = i + 1;
        const cls = flaggedSet.has(ln) ? "code-line flagged text-red-100" : "code-line text-slate-300";
        return `<div class="${cls}"><span class="text-slate-600 select-none text-right">${ln}</span><span class="whitespace-pre-wrap break-all">${escapeHtml(line) || " "}</span></div>`;
      })
      .join("");
    document.getElementById("file-viewer-code").innerHTML = codeLines;
  };

  listEl.querySelectorAll(".file-tree-item").forEach((btn) => {
    btn.addEventListener("click", () => selectFile(Number(btn.getAttribute("data-fidx"))));
  });

  if (files.length) selectFile(0);
}

function renderBadgeTab(report) {
  const origin = window.location.origin;
  const badgePath = `/api/badge/${report.repo_name}.svg`;
  const mdSnippet = `[![GitCyber Security](${origin}${badgePath})](${origin}/${report.repo_name})`;
  const curlCmd = `curl -X POST ${origin}/api/scan -H "Content-Type: application/json" -d '{"repo_url": "${report.repo_name}"}'`;

  document.getElementById("tab-badge").innerHTML = `
    <div class="space-y-4">
      <div class="rounded-xl border border-slate-800 bg-[#070b14] p-4 space-y-2">
        <div class="text-xs font-semibold text-slate-300">Live SVG Security Badge Preview</div>
        <img src="${escapeHtml(badgePath)}?t=${Date.now()}" alt="GitCyber Badge" class="h-6" />
      </div>
      <div class="rounded-xl border border-slate-800 bg-[#070b14] p-4 space-y-2">
        <div class="text-xs font-semibold text-slate-300">Markdown Badge Snippet (for README.md)</div>
        <pre class="p-3 rounded bg-black/60 text-xs font-mono text-cyan-300 overflow-x-auto">${escapeHtml(mdSnippet)}</pre>
      </div>
      <div class="rounded-xl border border-slate-800 bg-[#070b14] p-4 space-y-2">
        <div class="text-xs font-semibold text-slate-300">CI/CD & AI Agent Pre-Install Gate API</div>
        <pre class="p-3 rounded bg-black/60 text-xs font-mono text-emerald-300 overflow-x-auto">${escapeHtml(curlCmd)}</pre>
      </div>
    </div>
  `;
}

// Event Listeners
document.addEventListener("DOMContentLoaded", () => {
  loadDemos();

  document.getElementById("scan-form").addEventListener("submit", (e) => {
    e.preventDefault();
    startScan();
  });

  document.getElementById("lang-toggle").addEventListener("click", () => {
    applyLanguage(currentLang === "fr" ? "en" : "fr");
  });

  document.getElementById("error-close").addEventListener("click", hideError);

  // Evidence Tabs
  document.querySelectorAll(".tab-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      const target = btn.getAttribute("data-tab");
      document.querySelectorAll(".tab-btn").forEach((b) => {
        b.classList.remove("active", "border-cyan-400", "text-cyan-300");
        b.classList.add("border-transparent", "text-slate-400");
      });
      btn.classList.add("active", "border-cyan-400", "text-cyan-300");
      btn.classList.remove("border-transparent", "text-slate-400");

      document.querySelectorAll(".tab-pane").forEach((p) => p.classList.add("hidden"));
      document.getElementById(`tab-${target}`).classList.remove("hidden");
    });
  });

  // Graph Zoom & Export
  const canvas = document.getElementById("mermaid-canvas");
  document.getElementById("zoom-in-btn").addEventListener("click", () => {
    currentZoom = Math.min(2.2, +(currentZoom + 0.15).toFixed(2));
    canvas.style.transform = `scale(${currentZoom})`;
  });
  document.getElementById("zoom-out-btn").addEventListener("click", () => {
    currentZoom = Math.max(0.5, +(currentZoom - 0.15).toFixed(2));
    canvas.style.transform = `scale(${currentZoom})`;
  });
  document.getElementById("zoom-reset-btn").addEventListener("click", () => {
    currentZoom = 1.0;
    canvas.style.transform = "scale(1)";
  });
  document.getElementById("copy-mermaid-btn").addEventListener("click", () => {
    if (currentReport) navigator.clipboard.writeText(currentReport.mermaid_code);
  });
  document.getElementById("download-svg-btn").addEventListener("click", () => {
    const svgEl = canvas.querySelector("svg");
    if (!svgEl || !currentReport) return;
    const blob = new Blob([svgEl.outerHTML], { type: "image/svg+xml" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = `${currentReport.repo_name.replace("/", "_")}_security_graph.svg`;
    a.click();
  });
  document.getElementById("export-json-btn").addEventListener("click", () => {
    if (!currentReport) return;
    const blob = new Blob([JSON.stringify(currentReport, null, 2)], { type: "application/json" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = `${currentReport.repo_name.replace("/", "_")}_gitcyber_report.json`;
    a.click();
  });
  document.getElementById("copy-badge-btn").addEventListener("click", () => {
    if (!currentReport) return;
    const origin = window.location.origin;
    const md = `[![GitCyber Security](${origin}/api/badge/${currentReport.repo_name}.svg)](${origin}/${currentReport.repo_name})`;
    navigator.clipboard.writeText(md);
  });

  // GitDiagram-style direct URL mode (/owner/repo)
  const pathParts = window.location.pathname.replace(/^\/+|\/+$/g, "").split("/").filter(Boolean);
  if (pathParts.length >= 2) {
    const slug = `${pathParts[0]}/${pathParts[1]}`;
    document.getElementById("repo-input").value = slug;
    startScan(slug);
  }
});
