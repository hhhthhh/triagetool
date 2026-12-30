let lastRoot = null;
let lastMarkdown = "";
let lastHtml = "";
let lastIocs = { defanged: "", csv: "", stix: "" };
let lastResponseKit = null;
let lastCorrelations = [];
let lastHistoryId = null;
let lastFilePayload = null;
let lastPlugins = [];
let activeNode = null;
let activeTab = "overview";
let batchResults = [];
let activeBatchIdx = -1;
let batchPage = 1;
let signalsAll = [];
let signalsPage = 1;
let historyAll = [];
let historyPage = 1;
const PAGE_SIZE_SIGNALS = 10;
const PAGE_SIZE_HISTORY = 12;
const PAGE_SIZE_BATCH = 10;

const el = id => document.getElementById(id);

function showError(msg) {
  el("errorBox").textContent = msg;
  el("errorBox").classList.remove("hidden");
  window.scrollTo({ top: 0, behavior: "smooth" });
}
function clearError() {
  el("errorBox").classList.add("hidden");
}
let detonateTimerId = null;
let detonateStartMs = 0;

function setDetonateBanner(kind, title, detail = "") {
  const box = el("detonateStatusBanner");
  if (!box) return;
  if (!kind) {
    box.classList.add("hidden");
    box.innerHTML = "";
    return;
  }
  box.className = `detonate-banner ${kind}`;
  const icon = kind === "running"
    ? `<span class="spinner sm" aria-hidden="true" style="margin-right:6px;"></span>`
    : (kind === "error" ? "✗ " : (kind === "warn" ? "⏳ " : "✓ "));
  box.innerHTML = `
    <div style="flex:1;min-width:0;word-break:break-word;">
      <div>${icon}<strong>${escapeHtml(title)}</strong></div>
      ${detail ? `<div style="margin-top:3px;opacity:0.92;font-size:12px;">${escapeHtml(detail)}</div>` : ""}
    </div>
    ${kind !== "running" ? `<button type="button" class="secondary" style="padding:2px 8px;font-size:11px;flex-shrink:0;" onclick="setDetonateBanner(null)">×</button>` : ""}
  `;
}

function setDetonateBusy(busy, title, sub) {
  const ov = el("detonateOverlay");
  if (ov) ov.classList.toggle("hidden", !busy);
  if (title && el("detonateLoaderTitle")) el("detonateLoaderTitle").textContent = title;
  if (sub && el("detonateLoaderSub")) el("detonateLoaderSub").textContent = sub;
  if (busy) {
    setDetonateBanner("running", title || "Detonation in progress…", sub || "");
    if (!detonateTimerId) {
      detonateStartMs = Date.now();
      if (el("detonateElapsed")) el("detonateElapsed").textContent = "Elapsed: 0s";
      detonateTimerId = setInterval(() => {
        const secs = Math.floor((Date.now() - detonateStartMs) / 1000);
        if (el("detonateElapsed")) el("detonateElapsed").textContent = `Elapsed: ${secs}s`;
      }, 500);
    }
  } else {
    if (detonateTimerId) {
      clearInterval(detonateTimerId);
      detonateTimerId = null;
    }
  }
}

function renderPager(pagerId, totalItems, page, pageSize, onPage) {
  const box = el(pagerId);
  if (!box) return;
  const totalPages = Math.max(1, Math.ceil(totalItems / pageSize));
  if (totalPages <= 1) {
    box.classList.add("hidden");
    box.innerHTML = "";
    return;
  }
  const start = (page - 1) * pageSize + 1;
  const end = Math.min(totalItems, page * pageSize);
  box.classList.remove("hidden");
  box.innerHTML = `
    <span>Showing ${start}–${end} of ${totalItems}</span>
    <div class="row" style="gap:6px;">
      <button type="button" class="secondary" id="${pagerId}_prev" ${page <= 1 ? "disabled" : ""}>← Prev</button>
      <span>Page ${page} / ${totalPages}</span>
      <button type="button" class="secondary" id="${pagerId}_next" ${page >= totalPages ? "disabled" : ""}>Next →</button>
    </div>
  `;
  const prevBtn = el(`${pagerId}_prev`);
  const nextBtn = el(`${pagerId}_next`);
  if (prevBtn) prevBtn.onclick = () => onPage(Math.max(1, page - 1));
  if (nextBtn) nextBtn.onclick = () => onPage(Math.min(totalPages, page + 1));
}

function renderSignalsPage() {
  const tbody = el("signalsBody");
  if (!signalsAll.length) {
    tbody.innerHTML = `<tr><td colspan="5" style="color:var(--muted);">No signals collected (insufficient evidence — unknown ≠ benign).</td></tr>`;
    renderPager("signalsPager", 0, 1, PAGE_SIZE_SIGNALS, () => {});
    return;
  }
  const totalPages = Math.max(1, Math.ceil(signalsAll.length / PAGE_SIZE_SIGNALS));
  signalsPage = Math.min(Math.max(1, signalsPage), totalPages);
  const slice = signalsAll.slice((signalsPage - 1) * PAGE_SIZE_SIGNALS, signalsPage * PAGE_SIZE_SIGNALS);
  tbody.innerHTML = slice.map(s => `
    <tr>
      <td class="dir-${s.direction}">${s.direction}</td>
      <td>${s.severity.toFixed(2)}</td>
      <td><code>${escapeHtml(s.source)}</code></td>
      <td><strong>${escapeHtml(s.title)}</strong><div style="color:var(--muted);font-size:12px;">${escapeHtml(s.description)}</div></td>
      <td><code>${escapeHtml(s.evidence_ref || "")}</code></td>
    </tr>
  `).join("");
  renderPager("signalsPager", signalsAll.length, signalsPage, PAGE_SIZE_SIGNALS, p => {
    signalsPage = p;
    renderSignalsPage();
  });
}

function renderBatchPage() {
  if (!batchResults.length) return;
  const totalPages = Math.max(1, Math.ceil(batchResults.length / PAGE_SIZE_BATCH));
  batchPage = Math.min(Math.max(1, batchPage), totalPages);
  const offset = (batchPage - 1) * PAGE_SIZE_BATCH;
  const slice = batchResults.slice(offset, offset + PAGE_SIZE_BATCH);
  el("batchBody").innerHTML = slice.map((d, localIdx) => {
    const idx = offset + localIdx;
    const detState = d._detonateState || "";
    const detPill = detState === "running"
      ? ` <span class="pill" style="font-size:10px;color:#93c5fd;border-color:rgba(79,140,255,0.6);">⏳ Detonating…</span>`
      : (detState === "error"
        ? ` <span class="pill" style="font-size:10px;color:#fca5a5;border-color:rgba(239,68,68,0.6);">✗ Detonation Error</span>`
        : (detState === "done"
          ? ` <span class="pill" style="font-size:10px;color:#86efac;border-color:rgba(34,197,94,0.5);">✓ Detonated</span>`
          : ""));
    return `
      <tr style="cursor:pointer;${idx === activeBatchIdx ? "background:rgba(79,140,255,0.12);" : ""}" id="batchRow_${idx}">
        <td><strong>${escapeHtml(d.result.display_name)}</strong>${detPill}</td>
        <td>${escapeHtml(d.result.artifact_type)}</td>
        <td>${d.result.risk_score.toFixed(2)}</td>
        <td>${Math.round(d.result.confidence * 100)}%</td>
        <td class="verdict-${d.result.verdict}">${d.result.verdict}</td>
      </tr>
    `;
  }).join("");
  slice.forEach((_d, localIdx) => {
    const idx = offset + localIdx;
    el(`batchRow_${idx}`).onclick = () => {
      activeBatchIdx = idx;
      const item = batchResults[idx];
      lastFilePayload = item._filePayload || null;
      applyScanPayload(item);
      renderBatchPage();
    };
  });
  renderPager("batchPager", batchResults.length, batchPage, PAGE_SIZE_BATCH, p => {
    batchPage = p;
    renderBatchPage();
  });
}

function renderHistoryPage() {
  const tbody = el("historyBody");
  if (!historyAll.length) {
    tbody.innerHTML = `<tr><td colspan="6" style="color:var(--muted);">No scans recorded yet.</td></tr>`;
    renderPager("historyPager", 0, 1, PAGE_SIZE_HISTORY, () => {});
    return;
  }
  const totalPages = Math.max(1, Math.ceil(historyAll.length / PAGE_SIZE_HISTORY));
  historyPage = Math.min(Math.max(1, historyPage), totalPages);
  const slice = historyAll.slice((historyPage - 1) * PAGE_SIZE_HISTORY, historyPage * PAGE_SIZE_HISTORY);
  tbody.innerHTML = slice.map(it => `
    <tr style="cursor:pointer;" onclick="openHistory(${it.id})">
      <td><strong>${escapeHtml(it.display_name)}</strong></td>
      <td>${escapeHtml(it.client_name || "Default")}</td>
      <td>${escapeHtml(it.artifact_type)}</td>
      <td>${Number(it.risk_score).toFixed(2)}</td>
      <td class="verdict-${it.verdict}">${it.verdict}</td>
      <td>${escapeHtml(it.feedback_label || "—")}</td>
    </tr>
  `).join("");
  renderPager("historyPager", historyAll.length, historyPage, PAGE_SIZE_HISTORY, p => {
    historyPage = p;
    renderHistoryPage();
  });
}

function setBusy(busy, msg) {
  el("busyLine").classList.toggle("hidden", !busy);
  if (msg && el("busyText")) el("busyText").textContent = msg;
  const targets = ["scanIndicatorBtn", "scanTextBtn", "runDeepBtn"];
  targets.forEach(id => {
    const b = el(id);
    if (!b) return;
    b.disabled = busy;
    if (busy) {
      if (!b.dataset.origHtml) b.dataset.origHtml = b.innerHTML;
      b.innerHTML = `<span class="spinner sm" aria-hidden="true"></span> ${b.dataset.origHtml}`;
    } else if (b.dataset.origHtml) {
      b.innerHTML = b.dataset.origHtml;
      delete b.dataset.origHtml;
    }
  });
}

function riskColor(score) {
  if (score >= 9) return "var(--mal)";
  if (score >= 7) return "var(--high)";
  if (score >= 4) return "var(--susp)";
  if (score >= 2) return "var(--low)";
  return "var(--benign)";
}

async function loadStatus() {
  try {
    const res = await fetch("/api/status");
    const data = await res.json();
    el("onlineToggle").checked = !!data.defaults.online;
    el("modeSelect").value = data.defaults.mode || "triage";
    el("scoringModeSelect").value = data.defaults.scoring_mode || "noisy_or";
    el("llmToggle").checked = !!data.defaults.llm;
    if (!data.integrations.virustotal && !data.integrations.abuseipdb && !data.integrations.abusech_key) {
      el("caveatBanner").innerHTML = 'No external TI API keys configured. Click <strong>API Keys</strong> (left sidebar) to add free VirusTotal / abuse.ch / AbuseIPDB keys.';
    } else {
      el("caveatBanner").textContent = "";
    }
    if (data.integrations.config_path) el("cfgPathLabel").textContent = data.integrations.config_path;
    el("keyVt").placeholder = data.integrations.virustotal ? "•••••••• (saved — leave blank to keep)" : "Enter VT_API_KEY";
    el("keyAbuseCh").placeholder = data.integrations.abusech_key ? "•••••••• (saved — leave blank to keep)" : "Enter ABUSECH_AUTH_KEY";
    el("keyAbuseIp").placeholder = data.integrations.abuseipdb ? "•••••••• (saved — leave blank to keep)" : "Enter ABUSEIPDB_API_KEY";
    el("keyOtx").placeholder = data.integrations.otx ? "•••••••• (saved — leave blank to keep)" : "Enter OTX_API_KEY";
    el("keyUrlscan").placeholder = data.integrations.urlscan ? "•••••••• (saved — leave blank to keep)" : "URLSCAN_API_KEY";
    el("keyHybrid").placeholder = data.integrations.hybrid_analysis ? "•••••••• (saved — leave blank to keep)" : "HYBRID_ANALYSIS_API_KEY";
    el("keyTriage").placeholder = data.integrations.hatching_triage ? "•••••••• (saved — leave blank to keep)" : "TRIAGE_API_KEY";
    el("cfgMispUrl").value = data.integrations.misp_url || "";
    el("keyMisp").placeholder = data.integrations.misp ? "•••••••• (saved — leave blank to keep)" : "Enter MISP_API_KEY";
    if (el("cfgQemuWin")) el("cfgQemuWin").value = data.integrations.qemu_windows_image || "";
    if (el("cfgQemuLin")) el("cfgQemuLin").value = data.integrations.qemu_linux_image || "";
    el("keyWebhook").placeholder = data.integrations.webhook ? "•••••••• (saved — leave blank to keep)" : "https://hooks.slack.com/...";
    el("keyLlm").placeholder = data.integrations.llm_api_key ? "•••••••• (saved — leave blank to keep)" : "Optional";
    el("cfgLlmProvider").value = data.integrations.llm_provider || "auto";
    el("cfgLlmUrl").value = data.integrations.llm_base_url || "http://127.0.0.1:11434";
    el("cfgLlmModel").value = data.integrations.llm_model || "llama3.2";
    el("keyLlm").dataset.saved = data.integrations.llm_api_key ? "1" : "0";
    updateAiProviderFields(false);
    if (el("versionBadge")) el("versionBadge").textContent = `v${data.version}`;
    if (Array.isArray(data.plugins)) {
      lastPlugins = data.plugins;
      const avail = data.plugins.filter(p => p.available).length;
      if (el("pluginsCountBadge")) el("pluginsCountBadge").textContent = `${avail}/${data.plugins.length}`;
    }
  } catch (e) {}
}

function switchTab(name) {
  activeTab = name;
  const tabs = [
    ["overview", "tabBtnOverview", "tabOverview"],
    ["intel", "tabBtnIntel", "tabIntel"],
    ["signals", "tabBtnSignals", "tabSignals"],
    ["forensics", "tabBtnForensics", "tabForensics"],
    ["respond", "tabBtnRespond", "tabRespond"],
    ["graph", "tabBtnGraph", "tabGraph"],
  ];
  tabs.forEach(([key, btnId, panelId]) => {
    const active = key === name;
    if (el(btnId)) el(btnId).classList.toggle("active", active);
    if (el(panelId)) el(panelId).classList.toggle("hidden", !active);
  });
}

function buildDeterministicSummary(node) {
  const actionMap = {
    BLOCK_AND_ESCALATE: "Block/quarantine immediately and escalate for incident response.",
    QUARANTINE_AND_REVIEW: "Quarantine the artifact and perform targeted analyst verification (or sandbox detonation).",
    MANUAL_REVIEW: "Review the top signals and consider running sandbox detonation or Deep Local Diff before allowing.",
    ALLOW_WITH_LOGGING: "Allow with standard monitoring; no strong malicious indicators observed.",
    ALLOW: "Safe to allow based on current evidence.",
  };
  const sigs = [...(node.signals || [])].sort((a, b) => (b.severity * b.weight * b.reliability) - (a.severity * a.weight * a.reliability));
  const malSigs = sigs.filter(s => s.direction === "malicious").slice(0, 2).map(s => s.title);
  const benSigs = sigs.filter(s => s.direction === "benign").slice(0, 2).map(s => s.title);
  const topWhy = malSigs.length
    ? `Key drivers: ${malSigs.join("; ")}.`
    : (benSigs.length ? `Supporting benign evidence: ${benSigs.join("; ")}.` : "Limited evidence collected so far (unknown ≠ benign).");
  const nextStep = actionMap[node.recommended_action] || `Recommended action: ${node.recommended_action}.`;
  return {
    title: `${node.display_name} — ${node.verdict} (${node.risk_score.toFixed(2)}/10, ${Math.round(node.confidence * 100)}% confidence)`,
    reason: `This ${node.artifact_type} scored ${node.risk_score.toFixed(2)}/10 (${node.verdict}). ${topWhy} ${nextStep}`,
  };
}

function renderNode(node) {
  activeNode = node;
  el("resultArea").classList.remove("hidden");
  el("activeTypeLabel").textContent = `${node.artifact_type} • relation: ${node.relation}`;
  el("activeName").textContent = node.display_name;
  el("activeId").textContent = node.artifact_id;

  el("riskVal").textContent = node.risk_score.toFixed(2) + " / 10";
  el("riskBar").style.width = `${Math.min(100, node.risk_score * 10)}%`;
  el("riskBar").style.background = riskColor(node.risk_score);
  const vb = el("verdictBadge");
  vb.textContent = node.verdict;
  vb.className = `verdict-${node.verdict}`;

  const confPct = Math.round(node.confidence * 100);
  el("confVal").textContent = `${confPct}%`;
  el("confLabel").textContent = node.confidence_label;
  el("confBar").style.width = `${confPct}%`;
  const cb = node.confidence_breakdown;
  el("confBreakdown").textContent = `Coverage ${Math.round(cb.coverage*100)}% • Agreement ${Math.round(cb.agreement*100)}% • Reliability ${Math.round(cb.mean_reliability*100)}%`;

  el("actionPill").textContent = node.recommended_action;

  el("guardrailsBox").innerHTML = (node.guardrails_triggered || [])
    .map(g => `<span class="pill guardrail">${escapeHtml(g)}</span>`).join("");

  if (node.driven_by_display_name) {
    el("drivenByBox").textContent = `Driven by child: ${node.driven_by_display_name} (own risk: ${node.own_risk_score.toFixed(2)})`;
  } else {
    el("drivenByBox").textContent = "";
  }

  const ai = node.metadata && node.metadata.ai_analysis;
  const aiFailed = node.analyzers_failed && node.analyzers_failed.llm_semantic;
  const det = buildDeterministicSummary(node);
  el("aiCard").classList.remove("hidden");
  el("aiCard").style.borderLeftColor = riskColor(node.risk_score);
  if (ai && ai.reason) {
    el("aiMetaPill").textContent = `✓ AI • ${ai.provider} (${ai.model || "default"})`;
    el("aiMetaPill").style.color = "#4ade80";
    el("aiTitle").textContent = ai.title || det.title;
    el("aiReason").textContent = ai.reason;
    el("aiFindings").innerHTML = (ai.key_findings && ai.key_findings.length)
      ? `<strong>Key Findings:</strong><ul style="margin:4px 0 0 18px;padding:0;">${ai.key_findings.map(f => `<li>${escapeHtml(f)}</li>`).join("")}</ul>`
      : "";
    el("aiFpNotes").textContent = ai.false_positive_notes ? `False-positive notes: ${ai.false_positive_notes}` : "";
    el("aiNextSteps").innerHTML = (ai.recommended_next_steps && ai.recommended_next_steps.length)
      ? `<strong>Recommended Actions:</strong><ul style="margin:4px 0 0 18px;padding:0;">${ai.recommended_next_steps.map(s => `<li>${escapeHtml(s)}</li>`).join("")}</ul>`
      : "";
  } else {
    el("aiMetaPill").textContent = aiFailed ? "Deterministic (AI error)" : "Deterministic Summary";
    el("aiMetaPill").style.color = aiFailed ? "#fbbf24" : "#93c5fd";
    el("aiTitle").textContent = det.title;
    el("aiReason").textContent = det.reason;
    el("aiFindings").innerHTML = "";
    el("aiFpNotes").textContent = aiFailed ? `AI note: ${aiFailed}` : "";
    el("aiNextSteps").innerHTML = "";
  }

  const sigCount = (node.signals || []).length;
  if (el("tabSignalsCount")) el("tabSignalsCount").textContent = String(sigCount);

  signalsAll = [...(node.signals || [])].sort((a, b) => (b.severity * b.weight * b.reliability) - (a.severity * a.weight * a.reliability));
  signalsPage = 1;
  renderSignalsPage();
  renderTree();
  const hasIocs = Boolean(lastIocs.defanged && lastIocs.defanged !== "No IOCs extracted.");
  renderIntelCard(node, hasIocs);
  renderForensicsTab(node);
}

function escapeHtml(str) {
  return String(str).replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
}

function safeHttpUrl(url) {
  const s = String(url || "").trim();
  return /^https?:\/\//i.test(s) ? s : "";
}

function renderTree() {
  if (!lastRoot || !lastRoot.children || lastRoot.children.length === 0) {
    el("treeCard").classList.add("hidden");
    return;
  }
  el("treeCard").classList.remove("hidden");
  const container = el("treeContainer");
  container.innerHTML = "";
  function add(node, depth) {
    const div = document.createElement("div");
    div.className = "tree-node" + (activeNode === node ? " active" : "");
    div.style.marginLeft = `${depth * 22}px`;
    div.innerHTML = `
      <div><strong>${escapeHtml(node.display_name)}</strong> <span style="color:var(--muted);font-size:12px;">(${node.artifact_type}, ${node.relation})</span></div>
      <div class="pill" style="color:${riskColor(node.risk_score)};">${node.risk_score.toFixed(2)} • ${node.verdict}</div>
    `;
    div.onclick = () => renderNode(node);
    container.appendChild(div);
    (node.children || []).forEach(c => add(c, depth + 1));
  }
  add(lastRoot, 0);
}

function applyScanPayload(data, opts = {}) {
  lastRoot = data.result;
  lastMarkdown = data.markdown || "";
  lastHtml = data.html || "";
  lastHistoryId = data.history_id || null;
  lastIocs = {
    defanged: data.iocs_defanged || "",
    csv: data.iocs_csv || "",
    stix: data.iocs_stix || "",
  };
  lastResponseKit = data.response_kit || null;
  renderResponseKit(lastResponseKit);
  el("feedbackMsg").textContent = "";
  setDetonateBanner(null);
  el("fbTpBtn").classList.remove("active");
  el("fbFpBtn").classList.remove("active");

  // MITRE ATT&CK (highlight dynamic sandbox-observed techniques!)
  const mitre = data.mitre || [];
  if (mitre.length) {
    el("mitreCard").classList.remove("hidden");
    el("mitrePills").innerHTML = mitre.map(t => {
      const fromSandbox = t.source && t.source !== "static";
      const style = fromSandbox
        ? "text-decoration:none;color:#fed7aa;border-color:#f97316;background:rgba(249,115,22,0.16);"
        : "text-decoration:none;color:#93c5fd;border-color:#2563eb;";
      const tag = fromSandbox ? ` [${t.source}]` : "";
      const tactic = t.tactic ? ` • ${t.tactic}` : "";
      return `<a class="pill" style="${style}" href="${escapeHtml(t.url)}" target="_blank" rel="noopener noreferrer">${fromSandbox ? "🔥 " : ""}${escapeHtml(t.id)} — ${escapeHtml(t.name)}${escapeHtml(tactic)}${escapeHtml(tag)}</a>`;
    }).join("");
  } else {
    el("mitreCard").classList.add("hidden");
  }

  // Cross-scan correlation (keep stable order by history_id so the clicked row highlights in place)
  const corrs = data.correlations || [];
  lastCorrelations = corrs;
  if (corrs.length) {
    el("corrCard").classList.remove("hidden");
    const banner = data.cross_client_hit ? `<span class="pill guardrail" style="margin-bottom:6px;">CROSS-CLIENT CAMPAIGN</span>` : "";
    const curHid = lastHistoryId ? Number(lastHistoryId) : -1;
    const sharedUnion = [...new Set(corrs.flatMap(c => c.shared_indicators || []))].slice(0, 6);
    const allItems = [
      ...corrs.filter(c => Number(c.history_id) !== curHid),
      {
        history_id: curHid,
        display_name: (lastRoot && lastRoot.display_name) || "Current scan",
        client_name: (lastRoot && lastRoot.metadata && lastRoot.metadata.client_name) || "Default",
        risk_score: lastRoot ? Number(lastRoot.risk_score) : 0,
        verdict: (lastRoot && lastRoot.verdict) || "",
        shared_indicators: sharedUnion,
        cross_client: Boolean(data.cross_client_hit),
        _isCurrent: true,
      },
    ].sort((a, b) => Number(b.history_id) - Number(a.history_id));

    el("corrList").innerHTML = banner + allItems.map(c => {
      const active = Boolean(c._isCurrent);
      const clickAttr = active ? `style="cursor:default;"` : `onclick="selectCorrelation(${c.history_id}, this)"`;
      const sharedHtml = (c.shared_indicators && c.shared_indicators.length)
        ? ` <span style="color:var(--muted);font-size:12px;">shared: ${escapeHtml(c.shared_indicators.join(", "))}</span>`
        : "";
      return `
        <div class="tree-node${active ? " active" : ""}" data-hid="${c.history_id}" ${clickAttr}>
          <div>
            <strong>${escapeHtml(c.display_name)}</strong>
            ${active ? `<span class="pill" style="color:#93c5fd;border-color:rgba(96,165,250,0.6);">Viewing</span>` : ""}
            <span class="pill">${escapeHtml(c.client_name || "Default")}</span>
            ${c.cross_client ? `<span class="pill guardrail">cross-client</span>` : ""}
            ${sharedHtml}
          </div>
          <span class="pill" style="color:${riskColor(Number(c.risk_score))};">${Number(c.risk_score).toFixed(2)} • ${escapeHtml(c.verdict)}</span>
        </div>`;
    }).join("");
  } else {
    el("corrCard").classList.add("hidden");
  }

  // Auto-collapse input panel into compact '+ New Scan' bar once results load
  el("inputCard").classList.add("hidden");
  el("newScanBar").classList.remove("hidden");
  if (el("newScanActiveHint") && lastRoot) {
    el("newScanActiveHint").textContent = `Viewing: ${lastRoot.display_name} (${lastRoot.verdict})`;
  }

  // Defanged IOCs (populate both IOCs & Intel tab and Overview fallback when Sandbox hasn't run)
  const hasIocs = Boolean(lastIocs.defanged && lastIocs.defanged !== "No IOCs extracted.");
  if (hasIocs) {
    el("iocCard").classList.remove("hidden");
    el("iocText").textContent = lastIocs.defanged;
  } else {
    el("iocCard").classList.add("hidden");
  }

  el("runDeepBtn").classList.toggle("hidden", !lastFilePayload);
  el("detonateAutoBtn").title = lastFilePayload
    ? "Auto-detect OS/CPU architecture and detonate in isolated sandbox"
    : "Loaded from history — re-drop the file to detonate";
  renderIntelCard(lastRoot, hasIocs);
  renderNode(lastRoot);
  renderAttackGraph(lastRoot, data.iocs || {}, corrs);
  if (!opts.preserveTab) switchTab("overview");
}

function renderIntelCard(node, hasIocs = false) {
  const m = (node && node.metadata) || {};
  const intel = m.intel_summary || {};
  const bp = m.binary_profile || null;
  const pcapSum = m.pcap_summary || null;
  const vtb = m.vt_behaviour || null;
  const sb = m.sandbox_report || null;

  const badges = [];
  const sections = [];

  if (intel.virustotal) {
    const vt = intel.virustotal;
    if (vt.signed_verified) badges.push(`<span class="pill" style="color:#4ade80;">✓ Signed (${escapeHtml(vt.signers || "Verified")})</span>`);
    if (vt.threat_label) badges.push(`<span class="pill guardrail">${escapeHtml(vt.threat_label)}</span>`);
    sections.push(`
      <details class="intel-box" open>
        <summary>VirusTotal Summary — ${vt.malicious}/${vt.total} malicious${vt.yara_hits && vt.yara_hits.length ? ` • ${vt.yara_hits.length} YARA` : ""}</summary>
        <div class="intel-body">
          ${vt.meaningful_name ? `<div><strong>Name:</strong> ${escapeHtml(vt.meaningful_name)} (${escapeHtml(vt.type_description || "")})</div>` : ""}
          ${vt.signers ? `<div><strong>Signer:</strong> ${escapeHtml(vt.signers)} (${vt.signed_verified ? "Verified" : "Unverified"})</div>` : ""}
          ${vt.yara_hits && vt.yara_hits.length ? `<div><strong>YARA:</strong> ${escapeHtml(vt.yara_hits.join(", "))}</div>` : ""}
          ${vt.ids_hits && vt.ids_hits.length ? `<div><strong>IDS:</strong> ${escapeHtml(vt.ids_hits.join("; "))}</div>` : ""}
          ${vt.times_submitted ? `<div><strong>Submissions:</strong> ${vt.times_submitted}</div>` : ""}
        </div>
      </details>
    `);
  }

  if (pcapSum) {
    badges.push(`<span class="pill" style="color:#38bdf8;">PCAP: ${pcapSum.packets || 0} pkts (${pcapSum.noise_filtered || 0} noise filtered)</span>`);
    const pLines = [];
    if (pcapSum.dns_queries && pcapSum.dns_queries.length) pLines.push(`<div><strong>DNS Queries:</strong> ${escapeHtml(pcapSum.dns_queries.join(", "))}</div>`);
    if (pcapSum.tls_sni && pcapSum.tls_sni.length) pLines.push(`<div><strong>TLS SNI Hosts:</strong> ${escapeHtml(pcapSum.tls_sni.join(", "))}</div>`);
    if (pcapSum.external_ips && pcapSum.external_ips.length) pLines.push(`<div><strong>External IPs:</strong> ${escapeHtml(pcapSum.external_ips.join(", "))}</div>`);
    if (pcapSum.http_requests && pcapSum.http_requests.length) {
      pLines.push(`<div><strong>HTTP Requests:</strong><ul style="margin:4px 0 0 16px;padding:0;">${pcapSum.http_requests.slice(0, 8).map(r => `<li><code>${escapeHtml(r.method)} http://${escapeHtml(r.host)}${escapeHtml(r.uri)}</code>${r.user_agent ? ` <span style="color:var(--muted);">(${escapeHtml(r.user_agent)})</span>` : ""}</li>`).join("")}</ul></div>`);
    }
    if (pcapSum.suspicious_ports && pcapSum.suspicious_ports.length) pLines.push(`<div style="color:#fca5a5;"><strong>Suspicious Ports:</strong> ${escapeHtml(pcapSum.suspicious_ports.join(", "))}</div>`);
    if (pcapSum.endpoints && pcapSum.endpoints.length) pLines.push(`<div><strong>Top Endpoints:</strong> ${escapeHtml(pcapSum.endpoints.slice(0, 10).join(", "))}</div>`);
    sections.push(`
      <details class="intel-box" open>
        <summary>PCAP Network Analysis (${pcapSum.packets || 0} packets • ${pcapSum.noise_filtered || 0} noise filtered • ${pcapSum.malformed_packets || 0} malformed)</summary>
        <div class="intel-body">${pLines.join("") || "<div>No external flows extracted.</div>"}</div>
      </details>
    `);
  }

  if (intel.malwarebazaar) {
    const mb = intel.malwarebazaar;
    if (mb.signature) badges.push(`<span class="pill guardrail">MB: ${escapeHtml(mb.signature)}</span>`);
    sections.push(`
      <details class="intel-box" open>
        <summary>MalwareBazaar — ${escapeHtml(mb.signature || "Match")}</summary>
        <div class="intel-body">
          ${mb.delivery_method ? `<div><strong>Delivery:</strong> ${escapeHtml(mb.delivery_method)}</div>` : ""}
          ${mb.imphash ? `<div><strong>Imphash:</strong> <code>${escapeHtml(mb.imphash)}</code></div>` : ""}
          ${mb.tags && mb.tags.length ? `<div><strong>Tags:</strong> ${escapeHtml(mb.tags.join(", "))}</div>` : ""}
          ${mb.yara_rules && mb.yara_rules.length ? `<div><strong>YARA:</strong> ${escapeHtml(mb.yara_rules.join(", "))}</div>` : ""}
        </div>
      </details>
    `);
  }

  if (intel.abuseipdb || intel.otx) {
    const parts = [];
    if (intel.abuseipdb) {
      const a = intel.abuseipdb;
      badges.push(`<span class="pill">ISP: ${escapeHtml(a.isp || "?")} (${escapeHtml(a.country || "?")})</span>`);
      parts.push(`<div><strong>AbuseIPDB:</strong> ${a.score}% (${a.reports} reports) • ${escapeHtml(a.isp || "")} • ${escapeHtml(a.usage_type || "")}</div>`);
    }
    if (intel.otx) {
      parts.push(`<div><strong>OTX Pulses (${intel.otx.pulses}):</strong> ${escapeHtml((intel.otx.names || []).join(", "))}</div>`);
    }
    sections.push(`<details class="intel-box" open><summary>Network &amp; Reputation Context</summary><div class="intel-body">${parts.join("")}</div></details>`);
  }

  if (intel.urlscan) {
    const us = intel.urlscan;
    const usColor = us.malicious > 0 ? "#ef4444" : (us.total > 0 ? "#4ade80" : "var(--muted)");
    const scopeLabel = us.match_scope === "exact_url" ? "Exact URL" : (us.match_scope === "domain_fallback" ? "Domain fallback" : "Domain");
    const targetLabel = us.queried_url || us.domain || "";
    badges.push(`<span class="pill" style="color:${usColor};">urlscan: ${us.malicious}/${us.total} mal (${scopeLabel})</span>`);
    const summaryText = us.total > 0
      ? `urlscan.io Passive History — ${us.malicious}/${us.total} malicious [${scopeLabel}] (${escapeHtml(targetLabel)})`
      : `urlscan.io Passive History — 0 historical scans (${escapeHtml(targetLabel)})`;
    sections.push(`
      <details class="intel-box" open>
        <summary>${summaryText}</summary>
        <div class="intel-body">
          ${us.queried_url ? `<div><strong>URL:</strong> <code>${escapeHtml(us.queried_url)}</code></div>` : ""}
          ${us.total === 0 ? `<div style="color:var(--muted);">Queried urlscan.io passive index — no prior public scans found for this URL/domain.</div>` : ""}
          ${us.title ? `<div><strong>Page Title:</strong> ${escapeHtml(us.title)}</div>` : ""}
          ${us.ip ? `<div><strong>Resolved IP:</strong> <code>${escapeHtml(us.ip)}</code>${us.asn ? ` • ${escapeHtml(us.asn)}` : ""}${us.country ? ` (${escapeHtml(us.country)})` : ""}</div>` : ""}
          ${us.server ? `<div><strong>Server:</strong> ${escapeHtml(us.server)}</div>` : ""}
          ${us.scan_time ? `<div><strong>Latest Scan:</strong> ${escapeHtml(us.scan_time)}</div>` : ""}
          <div class="row" style="margin-top:4px;gap:8px;">
            ${safeHttpUrl(us.report_url) ? `<a class="pill" style="text-decoration:none;color:#93c5fd;" href="${escapeHtml(safeHttpUrl(us.report_url))}" target="_blank" rel="noopener noreferrer">${us.total > 0 ? "View urlscan.io Report ↗" : "Search on urlscan.io ↗"}</a>` : ""}
            ${safeHttpUrl(us.screenshot_url) ? `<a class="pill" style="text-decoration:none;color:#93c5fd;" href="${escapeHtml(safeHttpUrl(us.screenshot_url))}" target="_blank" rel="noopener noreferrer">View Screenshot ↗</a>` : ""}
          </div>
        </div>
      </details>
    `);
  }

  // Also surface urlscan.io passive history from child URL/domain nodes (e.g. embedded links in .eml or .pcap)
  if (!intel.urlscan && Array.isArray(node && node.children) && node.children.length) {
    const childUrlscans = [];
    const seenUs = new Set();
    const walkUs = n => {
      const cu = n && n.metadata && n.metadata.intel_summary && n.metadata.intel_summary.urlscan;
      const key = cu && (cu.queried_url || cu.domain);
      if (cu && key && !seenUs.has(key)) {
        seenUs.add(key);
        childUrlscans.push(cu);
      }
      (n && n.children || []).forEach(walkUs);
    };
    node.children.forEach(walkUs);
    if (childUrlscans.length) {
      const totalMal = childUrlscans.reduce((acc, u) => acc + (u.malicious || 0), 0);
      badges.push(`<span class="pill" style="color:${totalMal > 0 ? "#ef4444" : "#4ade80"};">urlscan: ${childUrlscans.length} URL(s)</span>`);
      const rows = childUrlscans.slice(0, 8).map(us => {
        const scope = us.match_scope === "exact_url" ? "Exact URL" : (us.match_scope === "domain_fallback" ? "Domain fallback" : "Domain");
        return `
        <div style="padding:6px 0;border-bottom:1px solid rgba(42,49,66,0.5);">
          <div><strong><code>${escapeHtml(us.queried_url || us.domain)}</code></strong> <span class="pill" style="font-size:10.5px;">${scope}</span></div>
          <div style="margin-top:2px;color:var(--muted);">${us.malicious}/${us.total} malicious${us.ip ? ` • <code>${escapeHtml(us.ip)}</code>` : ""}${us.asn ? ` (${escapeHtml(us.asn)})` : ""}${safeHttpUrl(us.report_url) ? ` • <a href="${escapeHtml(safeHttpUrl(us.report_url))}" target="_blank" rel="noopener noreferrer" style="color:#93c5fd;">Report ↗</a>` : ""}${safeHttpUrl(us.screenshot_url) ? ` • <a href="${escapeHtml(safeHttpUrl(us.screenshot_url))}" target="_blank" rel="noopener noreferrer" style="color:#93c5fd;">Screenshot ↗</a>` : ""}</div>
        </div>`;
      }).join("");
      sections.push(`
        <details class="intel-box" open>
          <summary>urlscan.io Passive History — ${childUrlscans.length} Embedded URL(s) / Domain(s)</summary>
          <div class="intel-body">${rows}</div>
        </details>
      `);
    }
  }

  if (bp) {
    const capNames = Object.keys(bp.capabilities || {});
    capNames.forEach(c => badges.push(`<span class="pill" style="color:#fbbf24;">${escapeHtml(c)}</span>`));
    const secSummary = (bp.sections || []).map(s => `${s.name} (ent ${s.entropy})`).join(", ");
    const capLines = capNames.map(c => `<div><strong>${escapeHtml(c)}:</strong> ${escapeHtml(bp.capabilities[c].join(", "))}</div>`).join("");
    sections.push(`
      <details class="intel-box" open>
        <summary>Binary Capabilities &amp; Sections (${escapeHtml(bp.format || "Binary")} • ${capNames.length} capability group(s))</summary>
        <div class="intel-body">
          ${bp.compile_time ? `<div><strong>Compiled:</strong> ${escapeHtml(bp.compile_time)}</div>` : ""}
          ${bp.imphash ? `<div><strong>Imphash:</strong> <code>${escapeHtml(bp.imphash)}</code></div>` : ""}
          ${secSummary ? `<div><strong>Sections:</strong> ${escapeHtml(secSummary)}</div>` : ""}
          ${capLines || "<div>No suspicious API clusters detected.</div>"}
        </div>
      </details>
    `);
  }

  if (pcapSum) {
    badges.push(`<span class="pill" style="color:#38bdf8;">PCAP: ${pcapSum.packets || 0} pkts (${pcapSum.noise_filtered || 0} noise filtered)</span>`);
    const pLines = [];
    if (pcapSum.dns_queries && pcapSum.dns_queries.length) pLines.push(`<div><strong>DNS Queries:</strong> ${escapeHtml(pcapSum.dns_queries.join(", "))}</div>`);
    if (pcapSum.tls_sni && pcapSum.tls_sni.length) pLines.push(`<div><strong>TLS SNI Hosts:</strong> ${escapeHtml(pcapSum.tls_sni.join(", "))}</div>`);
    if (pcapSum.external_ips && pcapSum.external_ips.length) pLines.push(`<div><strong>External IPs:</strong> ${escapeHtml(pcapSum.external_ips.join(", "))}</div>`);
    if (pcapSum.http_requests && pcapSum.http_requests.length) {
      pLines.push(`<div><strong>HTTP Requests:</strong><ul style="margin:4px 0 0 16px;padding:0;">${pcapSum.http_requests.slice(0, 8).map(r => `<li><code>${escapeHtml(r.method)} http://${escapeHtml(r.host)}${escapeHtml(r.uri)}</code>${r.user_agent ? ` <span style="color:var(--muted);">(${escapeHtml(r.user_agent)})</span>` : ""}</li>`).join("")}</ul></div>`);
    }
    if (pcapSum.suspicious_ports && pcapSum.suspicious_ports.length) pLines.push(`<div style="color:#fca5a5;"><strong>Suspicious Ports:</strong> ${escapeHtml(pcapSum.suspicious_ports.join(", "))}</div>`);
    if (pcapSum.endpoints && pcapSum.endpoints.length) pLines.push(`<div><strong>Top Endpoints:</strong> ${escapeHtml(pcapSum.endpoints.slice(0, 10).join(", "))}</div>`);
    sections.push(`
      <details class="intel-box" open>
        <summary>PCAP Network Analysis (${pcapSum.packets || 0} packets • ${pcapSum.noise_filtered || 0} noise filtered • ${pcapSum.malformed_packets || 0} malformed)</summary>
        <div class="intel-body">${pLines.join("") || "<div>No external flows extracted.</div>"}</div>
      </details>
    `);
  }

  if (vtb || sb) {
    const sbBadges = [];
    const sbParts = [];
    const kvRows = [];
    const addKv = (label, htmlVal) => kvRows.push(`<div class="sb-kv"><div class="sb-kv-label">${label}</div><div>${htmlVal}</div></div>`);

    if (sb) {
      const engineNames = {
        sandbox_docker: "Docker Sandbox",
        sandbox_wine: "Docker Wine",
        sandbox_qemu: "QEMU/KVM VM",
        sandbox_email_bundle: "Email Bundle Detonation",
        hybrid_analysis: "Hybrid Analysis",
        hatching_triage: "Hatching Tria.ge",
      };
      sbBadges.push(`<span class="pill" style="color:#93c5fd;">${escapeHtml(engineNames[sb.engine] || sb.engine)}</span>`);
      const vLabel = sb.verdict || sb.state || "done";
      const vCol = vLabel === "malicious" ? "#ef4444" : (vLabel === "suspicious" ? "#f59e0b" : "#4ade80");
      sbBadges.push(`<span class="pill" style="color:${vCol};">${escapeHtml(String(vLabel).toUpperCase())}</span>`);
      if (sb.timed_out) sbBadges.push(`<span class="pill guardrail">TIMED OUT</span>`);

      const metaItems = [];
      if (sb.detected_profile && sb.detected_profile.label) {
        metaItems.push(`<span><strong>Target:</strong> ${escapeHtml(sb.detected_profile.label)}</span>`);
      } else if (sb.runtime) {
        metaItems.push(`<span><strong>Runtime:</strong> ${escapeHtml(sb.runtime)}</span>`);
      }
      if (sb.emulated_with) metaItems.push(`<span><strong>Emulator:</strong> <code>${escapeHtml(sb.emulated_with)}</code></span>`);
      if (sb.image) metaItems.push(`<span><strong>Image:</strong> <code>${escapeHtml(sb.image)}</code></span>`);
      if (sb.exit_code !== undefined && sb.exit_code !== null) metaItems.push(`<span><strong>Exit:</strong> <code>${escapeHtml(String(sb.exit_code))}</code></span>`);
      if (sb.report_url) metaItems.push(`<a href="${escapeHtml(sb.report_url)}" target="_blank" rel="noopener noreferrer" style="color:#93c5fd;text-decoration:none;font-weight:600;">Full Cloud Report ↗</a>`);
      if (metaItems.length) {
        sbParts.push(`<div class="sb-meta-strip">${metaItems.join("")}</div>`);
      }

      if (sb.risk_assessment) {
        const ra = sb.risk_assessment;
        const raColor = ra.verdict === "malicious" ? "#ef4444" : (ra.verdict === "suspicious" ? "#f59e0b" : "#4ade80");
        sbParts.push(
          `<div style="padding:10px 12px;border-radius:8px;border:1px solid ${raColor};background:rgba(15,17,23,0.6);">` +
          `<strong style="color:${raColor};">Risk Assessment: ${escapeHtml(String(ra.verdict || "unknown").toUpperCase())}</strong>` +
          (ra.threat_score !== undefined && ra.threat_score !== null ? ` • Threat Score: <strong>${escapeHtml(String(ra.threat_score))}/100</strong>` : "") +
          (ra.av_detect !== undefined && ra.av_detect !== null ? ` • AV Detect: <strong>${escapeHtml(String(ra.av_detect))}%</strong>` : "") +
          (ra.vx_family ? ` • Family: <strong>${escapeHtml(ra.vx_family)}</strong>` : "") +
          (ra.classification_tags && ra.classification_tags.length ? `<div style="margin-top:4px;color:var(--muted);font-size:12px;">Tags: ${escapeHtml(ra.classification_tags.join(", "))}</div>` : "") +
          `</div>`
        );
      } else if (sb.threat_score !== undefined && sb.threat_score !== null) {
        addKv("Threat Score", `<strong>${escapeHtml(String(sb.threat_score))}/100</strong>${sb.vx_family ? ` • Family: <strong>${escapeHtml(sb.vx_family)}</strong>` : ""}`);
      } else if (sb.summary && sb.engine !== "sandbox_docker" && sb.engine !== "sandbox_wine" && sb.engine !== "sandbox_qemu") {
        sbParts.push(`<div style="font-size:13px;color:var(--muted);">${escapeHtml(sb.summary)}</div>`);
      }

      if (sb.mitre_attcks && sb.mitre_attcks.length) {
        const pills = sb.mitre_attcks.map(m => {
          const obj = typeof m === "string" ? { id: m, name: m, url: "https://attack.mitre.org/" } : m;
          const tac = obj.tactic ? ` (${obj.tactic})` : "";
          return `<a class="pill" style="text-decoration:none;color:#fed7aa;border-color:#f97316;background:rgba(249,115,22,0.16);" href="${escapeHtml(obj.url || "https://attack.mitre.org/")}" target="_blank" rel="noopener noreferrer">🔥 ${escapeHtml(obj.id)} — ${escapeHtml(obj.name)}${escapeHtml(tac)}</a>`;
        }).join(" ");
        addKv(`MITRE ATT&CK (${sb.mitre_attcks.length})`, `<div class="row" style="gap:6px;">${pills}</div>`);
      }

      const chipList = (items, style = "") => `<div class="row" style="gap:6px;">${items.map(x => `<span class="pill" style="font-size:11.5px;${style}">${escapeHtml(x)}</span>`).join("")}</div>`;
      if (sb.network_attempts && sb.network_attempts.length) addKv("Blocked Network", chipList(sb.network_attempts, "color:#fca5a5;border-color:rgba(239,68,68,0.45);"));
      if (sb.registry_keys && sb.registry_keys.length) addKv("Registry Persistence", chipList(sb.registry_keys, "color:#fed7aa;border-color:rgba(249,115,22,0.45);"));
      if (sb.suspicious_indicators && sb.suspicious_indicators.length) addKv("Suspicious Hits", chipList(sb.suspicious_indicators, "color:#fde68a;border-color:rgba(245,158,11,0.45);"));
      if (sb.signatures && sb.signatures.length) addKv(`Signatures (${sb.signatures.length})`, `<ul style="margin:0 0 0 16px;padding:0;">${sb.signatures.map(s => `<li>${escapeHtml(s)}</li>`).join("")}</ul>`);
      if (sb.processes && sb.processes.length) addKv("Processes", chipList(sb.processes));
      if (sb.domains && sb.domains.length) addKv("Contacted Domains", chipList(sb.domains));
      if (sb.hosts && sb.hosts.length) addKv("Contacted IPs", chipList(sb.hosts));
      if (sb.files_accessed && sb.files_accessed.length) addKv("Files Accessed", chipList(sb.files_accessed.slice(0, 8)));
      if (sb.fakenet && sb.fakenet.enabled) {
        const fn = sb.fakenet;
        const fnMeta = [];
        fnMeta.push(`<span class="pill" style="color:#38bdf8;border-color:rgba(56,189,248,0.45);background:rgba(56,189,248,0.12);">FakeNet: ${fn.total_events || 0} event(s)</span>`);
        if (fn.transparent_redirect) fnMeta.push(`<span class="pill" style="color:#4ade80;font-size:11px;">iptables REDIRECT</span>`);
        if (fn.tls_ready) fnMeta.push(`<span class="pill" style="color:#c084fc;font-size:11px;">TLS/HTTPS Intercept</span>`);
        const fnBlocks = [`<div class="row" style="gap:6px;margin-bottom:6px;">${fnMeta.join("")}</div>`];

        if (fn.http_requests && fn.http_requests.length) {
          const rows = fn.http_requests.slice(0, 10).map(r => {
            const url = `${r.proto || "http"}://${r.host || r.orig_dst || ""}${r.uri || "/"}`;
            const ua = r.user_agent ? ` <span style="color:var(--muted);">UA: ${escapeHtml(r.user_agent)}</span>` : "";
            const dst = r.orig_dst ? ` <span style="color:var(--muted);">[→ ${escapeHtml(r.orig_dst)}]</span>` : "";
            const body = r.body_preview ? `<div style="margin-top:2px;padding:4px 6px;background:rgba(15,17,23,0.7);border-radius:4px;font-family:monospace;font-size:11px;color:#fde68a;word-break:break-all;">Body: ${escapeHtml(r.body_preview)}</div>` : "";
            const tlsErr = r.tls_error ? ` <span style="color:#fca5a5;">(TLS: ${escapeHtml(r.tls_error)})</span>` : "";
            return `<li style="margin-bottom:5px;"><strong>${escapeHtml(r.method || "GET")}</strong> <code>${escapeHtml(url)}</code>${dst}${ua}${tlsErr}${body}</li>`;
          }).join("");
          fnBlocks.push(`<div style="margin-top:4px;"><strong>HTTP / Decrypted HTTPS Requests (${fn.http_requests.length}):</strong><ul style="margin:4px 0 0 16px;padding:0;font-size:12px;">${rows}</ul></div>`);
        }
        if (fn.dns_queries && fn.dns_queries.length) {
          const qPills = fn.dns_queries.slice(0, 12).map(q => `<span class="pill" style="font-size:11px;color:#93c5fd;">${escapeHtml(q.qtype || "A")} ${escapeHtml(q.qname)}</span>`).join("");
          fnBlocks.push(`<div style="margin-top:6px;"><strong>Simulated DNS Queries (${fn.dns_queries.length}):</strong><div class="row" style="margin-top:4px;gap:5px;">${qPills}</div></div>`);
        }
        if (fn.irc_sessions && fn.irc_sessions.length) {
          const ircRows = fn.irc_sessions.map(s => `<li><code>${escapeHtml(s.orig_dst)}</code> nick=<code>${escapeHtml(s.nick || "?")}</code> channels=<code>${escapeHtml((s.channels || []).join(", "))}</code></li>`).join("");
          fnBlocks.push(`<div style="margin-top:6px;"><strong>IRC Botnet Sessions:</strong><ul style="margin:4px 0 0 16px;padding:0;font-size:12px;">${ircRows}</ul></div>`);
        }
        if (fn.smtp_sessions && fn.smtp_sessions.length) {
          const smtpRows = fn.smtp_sessions.map(s => `<li><code>${escapeHtml(s.orig_dst)}</code> from=<code>${escapeHtml(s.mail_from || "?")}</code> to=<code>${escapeHtml((s.rcpt_to || []).join(", "))}</code></li>`).join("");
          fnBlocks.push(`<div style="margin-top:6px;"><strong>SMTP Sessions:</strong><ul style="margin:4px 0 0 16px;padding:0;font-size:12px;">${smtpRows}</ul></div>`);
        }
        if (fn.ftp_sessions && fn.ftp_sessions.length) {
          const ftpRows = fn.ftp_sessions.map(s => `<li><code>${escapeHtml(s.orig_dst)}</code> user=<code>${escapeHtml(s.user || "?")}</code> cmds=<code>${escapeHtml((s.commands || []).slice(0, 4).join("; "))}</code></li>`).join("");
          fnBlocks.push(`<div style="margin-top:6px;"><strong>FTP Sessions:</strong><ul style="margin:4px 0 0 16px;padding:0;font-size:12px;">${ftpRows}</ul></div>`);
        }
        if (fn.raw_beacons && fn.raw_beacons.length) {
          const rawRows = fn.raw_beacons.slice(0, 8).map(b => `<li><code>${escapeHtml(b.proto)} → ${escapeHtml(b.orig_dst)}</code> (${b.bytes || 0}B)${b.payload_ascii ? ` <code>${escapeHtml(b.payload_ascii)}</code>` : ""}</li>`).join("");
          fnBlocks.push(`<div style="margin-top:6px;"><strong>Raw TCP/UDP C2 Beacons (${fn.raw_beacons.length}):</strong><ul style="margin:4px 0 0 16px;padding:0;font-size:12px;">${rawRows}</ul></div>`);
        }
        if ((fn.total_events || 0) === 0) {
          fnBlocks.push(`<div style="font-size:12px;color:var(--muted);">No outbound network activity observed during simulated-internet execution.</div>`);
        }
        addKv("Simulated Internet (FakeNet)", fnBlocks.join(""));
      }
      if (sb.pcap && sb.pcap.download_url) {
        const pc = sb.pcap;
        const dlUrl = `${pc.download_url}?name=${encodeURIComponent(pc.filename || "capture.pcap")}`;
        const epHtml = (pc.endpoints && pc.endpoints.length)
          ? `<div class="row" style="margin-top:6px;gap:5px;">${pc.endpoints.map(ep => `<span class="pill" style="font-size:11px;color:#93c5fd;">${escapeHtml(ep)}</span>`).join("")}</div>`
          : "";
        const dnsHtml = (pc.dns_queries && pc.dns_queries.length)
          ? `<div style="margin-top:4px;font-size:12px;"><strong>DNS:</strong> ${escapeHtml(pc.dns_queries.slice(0, 6).join(", "))}</div>`
          : "";
        const sniHtml = (pc.tls_sni && pc.tls_sni.length)
          ? `<div style="margin-top:4px;font-size:12px;"><strong>TLS SNI:</strong> ${escapeHtml(pc.tls_sni.slice(0, 6).join(", "))}</div>`
          : "";
        const noiseNote = pc.noise_filtered ? ` • ${pc.noise_filtered} noise filtered` : "";
        addKv(
          "PCAP (Wireshark)",
          `<div class="row" style="gap:10px;">` +
          `<a class="pill" style="text-decoration:none;color:#86efac;border-color:rgba(34,197,94,0.5);background:rgba(34,197,94,0.12);padding:5px 12px;" href="${escapeHtml(dlUrl)}" download="${escapeHtml(pc.filename || "capture.pcap")}">⬇ Download ${escapeHtml(pc.filename || "capture.pcap")}</a>` +
          `<span style="font-size:12px;color:var(--muted);">${pc.packets || 0} packet(s)${noiseNote} • ${Math.max(1, Math.round((pc.bytes || 0) / 1024))} KB</span>` +
          `</div>${epHtml}${dnsHtml}${sniHtml}`
        );
      }

      if (sb.artifacts && sb.artifacts.length) {
        const artCards = sb.artifacts.map(a => {
          const det = a.detonation;
          const statusPill = det
            ? `<span class="pill" style="color:${det.verdict === "malicious" ? "#ef4444" : (det.verdict === "suspicious" ? "#f59e0b" : "#4ade80")};">${escapeHtml(det.engine)} • ${escapeHtml(String(det.verdict || "done").toUpperCase())} (exit ${det.exit_code})</span>`
            : `<span class="pill" style="color:var(--muted);">Hashed &amp; TIP-checked</span>`;
          const tipHtml = (a.tip_malicious_hits && a.tip_malicious_hits.length)
            ? `<div style="margin-top:4px;color:#fca5a5;"><strong>TIP Hits:</strong> ${escapeHtml(a.tip_malicious_hits.join("; "))}</div>`
            : `<div style="margin-top:4px;color:var(--muted);">TIP Hits: none</div>`;
          const outHtml = det && det.stdout_preview
            ? `<pre class="sb-term" style="margin-top:6px;">${escapeHtml(det.stdout_preview.trim())}</pre>`
            : "";
          const noteHtml = a.note ? `<div style="margin-top:4px;color:var(--muted);font-size:12px;">${escapeHtml(a.note)}</div>` : "";
          return (
            `<details class="intel-box" open>` +
            `<summary>${escapeHtml(a.filename)} <span style="color:var(--muted);font-weight:400;">(${escapeHtml(a.relation)})</span> ${statusPill}</summary>` +
            `<div class="intel-body">` +
            `<div><strong>SHA-256:</strong> <code>${escapeHtml(a.sha256)}</code> • <strong>MD5:</strong> <code>${escapeHtml(a.md5)}</code></div>` +
            `<div><strong>Target:</strong> ${escapeHtml(a.profile || "")}</div>` +
            tipHtml + noteHtml + outHtml +
            `</div></details>`
          );
        }).join("");
        sbParts.push(`<div><div class="sb-kv-label" style="margin-bottom:6px;">Email Attachments (${sb.artifacts.length})</div><div style="display:grid;gap:8px;">${artCards}</div></div>`);
      }
      if (sb.urls_checked && sb.urls_checked.length) {
        addKv(`URLs Checked (${sb.urls_checked.length})`, chipList(sb.urls_checked));
      }
      if (kvRows.length) sbParts.push(`<div class="sb-kv-list">${kvRows.join("")}</div>`);

      if (sb.stdout_preview) {
        sbParts.push(`<div><div class="sb-kv-label" style="margin-bottom:4px;">Console Output (stdout)</div><pre class="sb-term">${escapeHtml(sb.stdout_preview.trim())}</pre></div>`);
      } else if (sb.engine === "sandbox_docker" || sb.engine === "sandbox_wine" || sb.engine === "sandbox_qemu") {
        sbParts.push(`<div style="font-size:12px;color:var(--muted);">Console output (stdout): (empty)</div>`);
      }
      if (sb.stderr_preview) {
        sbParts.push(`<div><div class="sb-kv-label" style="margin-bottom:4px;color:#fca5a5;">Error / Trace Output (stderr)</div><pre class="sb-term" style="color:#fca5a5;">${escapeHtml(sb.stderr_preview.trim())}</pre></div>`);
      }

      if (sb.isolation && sb.isolation.length) {
        sbParts.push(
          `<details style="font-size:12px;color:var(--muted);">` +
          `<summary style="cursor:pointer;user-select:none;">🔒 Isolation lockdown active (${sb.isolation.length} controls)</summary>` +
          `<div class="row" style="margin-top:6px;gap:5px;">${sb.isolation.map(x => `<span class="pill" style="font-size:11px;padding:2px 8px;">${escapeHtml(x)}</span>`).join("")}</div>` +
          `</details>`
        );
      }

      if ((sb.engine === "hybrid_analysis" || sb.engine === "hatching_triage") && !sb.ready && (sb.job_id || sb.sample_id)) {
        sbParts.push(`<div><button id="fetchSandboxBtn" class="secondary" type="button" style="padding:6px 12px;font-size:12px;">↻ Fetch Sandbox Report</button></div>`);
      }
    }
    if (vtb) {
      const vtRows = [];
      if (vtb.processes_created && vtb.processes_created.length) vtRows.push(`<div class="sb-kv"><div class="sb-kv-label">VT Processes</div><div>${escapeHtml(vtb.processes_created.join(", "))}</div></div>`);
      if (vtb.dns_lookups && vtb.dns_lookups.length) vtRows.push(`<div class="sb-kv"><div class="sb-kv-label">VT DNS Lookups</div><div>${escapeHtml(vtb.dns_lookups.join(", "))}</div></div>`);
      if (vtb.files_written && vtb.files_written.length) vtRows.push(`<div class="sb-kv"><div class="sb-kv-label">VT Files Written</div><div>${escapeHtml(vtb.files_written.join(", "))}</div></div>`);
      if (vtRows.length) sbParts.push(`<div class="sb-kv-list">${vtRows.join("")}</div>`);
    }
    el("sandboxCard").classList.remove("hidden");
    el("sandboxBadges").innerHTML = sbBadges.join("");
    el("sandboxSections").innerHTML = sbParts.join("");
    if (el("fetchSandboxBtn") && sb) {
      el("fetchSandboxBtn").onclick = () => fetchSandboxReport(sb);
    }
    // Sandbox ran -> hide Overview IOC fallback (IOCs stay on IOCs & Intel tab)
    el("overviewIocCard").classList.add("hidden");
  } else {
    el("sandboxCard").classList.add("hidden");
    el("sandboxBadges").innerHTML = "";
    el("sandboxSections").innerHTML = "";
    // Sandbox not run -> show IOCs in slot #4 on Overview if available
    if (hasIocs) {
      el("overviewIocCard").classList.remove("hidden");
      el("overviewIocText").textContent = lastIocs.defanged;
    } else {
      el("overviewIocCard").classList.add("hidden");
    }
  }

  if (sections.length) {
    el("intelCard").classList.remove("hidden");
    el("intelBadges").innerHTML = badges.slice(0, 6).join("");
    el("intelSections").innerHTML = sections.join("");
  } else {
    el("intelCard").classList.add("hidden");
  }

  const iocLineCount = hasIocs ? lastIocs.defanged.split("\n").filter(l => l.trim() && !l.endsWith(":")).length : 0;
  const intelCount = sections.length + (iocLineCount > 0 ? iocLineCount : 0);
  if (el("tabIntelCount")) el("tabIntelCount").textContent = String(intelCount);
  if (el("intelEmptyMsg")) el("intelEmptyMsg").classList.toggle("hidden", sections.length > 0 || hasIocs);
}

async function fetchSandboxReport(sb) {
  if (!lastRoot || !sb) return;
  clearError();
  setBusy(true, `Fetching ${sb.engine} behavioral report…`);
  try {
    const cid = el("activeClientSelect").value;
    const payload = {
      engine: sb.engine,
      job_id: sb.job_id || "",
      sample_id: sb.sample_id || "",
      sha256: sb.sha256 || "",
      history_id: lastHistoryId,
      scoring_mode: el("scoringModeSelect").value,
      result: lastRoot,
    };
    if (cid) payload.client_id = Number(cid);
    const res = await fetch("/api/detonate/fetch", {
      method: "POST",
      headers: {"Content-Type": "application/json"},
      body: JSON.stringify(payload),
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || "Failed to fetch sandbox report");
    if (data.result) {
      applyScanPayload(data);
      const rep = data.sandbox_report || {};
      el("feedbackMsg").style.color = rep.ready ? "#4ade80" : "#fbbf24";
      el("feedbackMsg").textContent = rep.ready
        ? `✓ Sandbox report pulled (${rep.verdict}, score ${rep.threat_score}/100) — artifact re-scored.`
        : `⏳ Cloud VM still running (${rep.state || "IN_PROGRESS"}) — click 'Fetch Sandbox Report' again in ~20s.`;
    }
  } catch (e) {
    showError(e.message);
  } finally {
    setBusy(false);
  }
}

async function provisionSandboxImage(kind, imageName) {
  setDetonateBusy(true, `Building '${kind}' Sandbox Image`, `Provisioning ${imageName} — one-time setup, please wait…`);
  try {
    const startRes = await fetch("/api/sandbox/provision", {
      method: "POST",
      headers: {"Content-Type": "application/json"},
      body: JSON.stringify({ kind }),
    });
    const start = await startRes.json();
    if (!startRes.ok) throw new Error(start.error || "Failed to start sandbox image build");
    const jid = start.job_id;
    while (true) {
      await new Promise(r => setTimeout(r, 800));
      const poll = await fetch(`/api/jobs/${jid}`);
      const job = await poll.json();
      if (!poll.ok) throw new Error(job.error || "Build job lost");
      setDetonateBusy(true, `Building '${kind}' Sandbox Image`, job.stage || `Building ${imageName}…`);
      if (job.status === "done") return job.result;
      if (job.status === "error") throw new Error(job.error || "Sandbox image build failed");
    }
  } finally {
    setDetonateBusy(false);
  }
}

function syncActiveBatchItem(data) {
  if (activeBatchIdx >= 0 && activeBatchIdx < batchResults.length && data && data.result) {
    data._filePayload = lastFilePayload;
    batchResults[activeBatchIdx] = data;
    renderBatchPage();
  }
}

async function runDetonation(engine, skipConfirm = false) {
  if (!lastRoot) return;
  if (!lastFilePayload) {
    showError("This result was loaded from scan history (raw file bytes are not stored in SQLite). Re-drop the file above to detonate it.");
    return;
  }
  const netMode = el("sandboxNetworkSelect") ? el("sandboxNetworkSelect").value : "simulated";
  const isSimulated = netMode === "simulated";
  const netDesc = isSimulated ? "Simulated Internet (FakeNet + PCAP, zero egress)" : "Air-Gapped (--network=none)";
  const labels = {
    auto: `Auto-Detected Isolated Sandbox (${netDesc})`,
    docker: `Docker Multi-Arch Linux Sandbox (${netDesc})`,
    wine: `Docker Wine Windows Sandbox (${netDesc})`,
    qemu: `QEMU/KVM Full VM (${isSimulated ? "restricted PCAP" : "-nic none"})`,
    hybrid_analysis: "Hybrid Analysis (Cloud)",
    hatching_triage: "Hatching Tria.ge (Cloud)",
  };
  const label = labels[engine] || engine;
  if (!skipConfirm && !confirm(`Manually detonate '${lastFilePayload.filename}' using ${label}?`)) return;
  clearError();
  const batchIdxAtStart = activeBatchIdx;
  if (batchIdxAtStart >= 0 && batchResults[batchIdxAtStart]) {
    batchResults[batchIdxAtStart]._detonateState = "running";
    renderBatchPage();
  }
  setDetonateBusy(true, `Detonating ${lastFilePayload.filename}`, `Preparing ${label}…`);
  try {
    const cid = el("activeClientSelect").value;
    const payload = {
      ...lastFilePayload,
      engine,
      async: true,
      history_id: lastHistoryId,
      capture_pcap: isSimulated,
      archive_password: el("archivePwdInput") ? el("archivePwdInput").value.trim() : "",
      scoring_mode: el("scoringModeSelect").value,
      result: lastRoot,
    };
    if (cid) payload.client_id = Number(cid);
    const res = await fetch("/api/detonate", {
      method: "POST",
      headers: {"Content-Type": "application/json"},
      body: JSON.stringify(payload),
    });
    let data = await res.json();
    if (res.status === 202 && data.job_id) {
      while (true) {
        await new Promise(r => setTimeout(r, 400));
        const poll = await fetch(`/api/jobs/${data.job_id}`);
        const job = await poll.json();
        if (!poll.ok) throw new Error(job.error || "Detonation job lost");
        const stg = job.stage || `Running in ${label}…`;
        setDetonateBusy(true, `Detonating ${lastFilePayload.filename}`, stg);
        if (job.status === "done") { data = job.result; break; }
        if (job.status === "error") throw new Error(job.error || "Detonation failed");
      }
    } else if (!res.ok && !(res.status === 428 && data.needs_provision)) {
      throw new Error(data.error || "Detonation failed");
    }
    if (data && data.needs_provision && data.image_kind) {
      setDetonateBusy(false);
      setDetonateBanner("warn", `Sandbox image '${data.image}' needs one-time build`, "Confirm the prompt to build it locally.");
      const ok = confirm(
        `Sandbox image '${data.image}' is not built yet.\n\n` +
        `Build it locally now? (One-time setup; ~1–3 min depending on network speed.)`
      );
      if (!ok) {
        if (batchIdxAtStart >= 0 && batchResults[batchIdxAtStart]) {
          batchResults[batchIdxAtStart]._detonateState = "";
          renderBatchPage();
        }
        setDetonateBanner(null);
        return;
      }
      await provisionSandboxImage(data.image_kind, data.image);
      return await runDetonation(engine, true);
    }
    if (data && data.result) {
      const rep = data.sandbox_report || {};
      const usedEngine = rep.engine || engine;
      const isLocal = ["sandbox_docker", "sandbox_wine", "sandbox_qemu", "sandbox_email_bundle"].includes(usedEngine);
      const isSbError = String(rep.verdict || "").toLowerCase() === "error";
      if (batchIdxAtStart >= 0 && batchResults[batchIdxAtStart]) {
        data._detonateState = isSbError ? "error" : "done";
      }
      syncActiveBatchItem(data);
      applyScanPayload(data);
      if (isSbError) {
        setDetonateBanner("error", `Detonation encountered an execution error (${usedEngine}, exit ${rep.exit_code})`, rep.stderr_preview || rep.summary || "Check Sandbox Analysis details below.");
      } else if (isLocal || rep.ready) {
        setDetonateBanner("ok", `Detonation complete (${usedEngine}) — artifact re-scored`, rep.summary || "");
      } else {
        setDetonateBanner("warn", `Submitted to ${usedEngine} (job ${rep.job_id || rep.sample_id || "?"})`, "Cloud VM takes ~1–2 min — click '↻ Fetch Sandbox Report' below to pull behavior & re-score.");
      }
    }
  } catch (e) {
    if (batchIdxAtStart >= 0 && batchResults[batchIdxAtStart]) {
      batchResults[batchIdxAtStart]._detonateState = "error";
      renderBatchPage();
    }
    setDetonateBanner("error", "Detonation failed", e.message || "Unknown detonation error");
    showError(e.message);
  } finally {
    setDetonateBusy(false);
  }
}

async function runJob(payload, busyLabel) {
  clearError();
  setBusy(true, busyLabel || "Starting analysis…");
  const cid = el("activeClientSelect").value;
  if (cid) payload.client_id = Number(cid);
  const res = await fetch("/api/jobs", {
    method: "POST",
    headers: {"Content-Type": "application/json"},
    body: JSON.stringify(payload),
  });
  const start = await res.json();
  if (!res.ok) throw new Error(start.error || "Failed to start job");
  const jid = start.job_id;
  while (true) {
    await new Promise(r => setTimeout(r, 350));
    const poll = await fetch(`/api/jobs/${jid}`);
    const job = await poll.json();
    if (!poll.ok) throw new Error(job.error || "Job lost");
    if (el("busyText")) el("busyText").textContent = job.stage || "Analyzing…";
    if (job.status === "done") return job.result;
    if (job.status === "error") throw new Error(job.error || "Scan failed");
  }
}

async function scanIndicator() {
  const indicator = el("indicatorInput").value.trim();
  if (!indicator) return showError("Enter a hash, URL, domain, or IP first.");
  lastFilePayload = null;
  try {
    const data = await runJob({
      kind: "indicator",
      indicator,
      online: el("onlineToggle").checked,
      mode: el("modeSelect").value,
      scoring_mode: el("scoringModeSelect").value,
      llm: el("llmToggle").checked,
    }, "Querying threat-intel & heuristics…");
    applyScanPayload(data);
  } catch (e) {
    showError(e.message);
  } finally {
    setBusy(false);
  }
}

async function scanRawText() {
  const text = el("rawTextInput").value;
  if (!text.trim()) return showError("Paste email source, headers, or script text first.");
  const filename = el("rawFilenameInput").value.trim() || "pasted.eml";
  lastFilePayload = { kind: "text", text, filename };
  try {
    const data = await runJob({
      ...lastFilePayload,
      online: el("onlineToggle").checked,
      mode: el("modeSelect").value,
      scoring_mode: el("scoringModeSelect").value,
      llm: el("llmToggle").checked,
    }, "Analyzing pasted content…");
    applyScanPayload(data);
  } catch (e) {
    showError(e.message);
  } finally {
    setBusy(false);
  }
}

function readFileB64(file) {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(String(reader.result).split(",")[1] || "");
    reader.onerror = () => reject(reader.error);
    reader.readAsDataURL(file);
  });
}

async function scanFiles(fileList) {
  const files = Array.from(fileList || []);
  if (!files.length) return;
  clearError();
  setBusy(true);
  const pwd = el("archivePwdInput").value.trim();
  try {
    if (files.length === 1) {
      batchResults = [];
      activeBatchIdx = -1;
      el("batchCard").classList.add("hidden");
      const b64 = await readFileB64(files[0]);
      lastFilePayload = { kind: "file", filename: files[0].name, content_base64: b64 };
      const data = await runJob({
        ...lastFilePayload,
        online: el("onlineToggle").checked,
        mode: el("modeSelect").value,
        scoring_mode: el("scoringModeSelect").value,
        llm: el("llmToggle").checked,
        archive_password: pwd,
      }, `Analyzing ${files[0].name}…`);
      applyScanPayload(data);
    } else {
      const results = [];
      for (let i = 0; i < files.length; i++) {
        if (el("busyText")) el("busyText").textContent = `Batch scanning ${i + 1}/${files.length}: ${files[i].name}…`;
        const b64 = await readFileB64(files[i]);
        const fp = { kind: "file", filename: files[i].name, content_base64: b64 };
        const data = await runJob({
          ...fp,
          online: el("onlineToggle").checked,
          mode: el("modeSelect").value,
          scoring_mode: el("scoringModeSelect").value,
          llm: el("llmToggle").checked,
          archive_password: pwd,
        }, `Batch ${i + 1}/${files.length}: ${files[i].name}…`);
        data._filePayload = fp;
        results.push(data);
      }
      results.sort((a, b) => b.result.risk_score - a.result.risk_score);
      batchResults = results;
      activeBatchIdx = 0;
      batchPage = 1;
      el("batchCard").classList.remove("hidden");
      renderBatchPage();
      lastFilePayload = batchResults[0]._filePayload || null;
      applyScanPayload(batchResults[0]);
    }
  } catch (e) {
    showError(e.message);
  } finally {
    setBusy(false);
  }
}

async function runDeepDiff() {
  if (!lastFilePayload || !lastRoot) return;
  const oldSigs = new Set((lastRoot.signals || []).map(s => s.title));
  try {
    const data = await runJob({
      ...lastFilePayload,
      history_id: lastHistoryId,
      online: el("onlineToggle").checked,
      mode: "deep",
      scoring_mode: el("scoringModeSelect").value,
      llm: el("llmToggle").checked,
      archive_password: el("archivePwdInput").value.trim(),
    }, "Running deep local investigation (all CLI plugins)…");
    const newOnes = (data.result.signals || []).filter(s => !oldSigs.has(s.title)).length;
    syncActiveBatchItem(data);
    applyScanPayload(data);
    el("feedbackMsg").textContent = `Deep investigation complete — ${newOnes} new signal(s) discovered.`;
  } catch (e) {
    showError(e.message);
  } finally {
    setBusy(false);
  }
}

function download(filename, text, mime) {
  const blob = new Blob([text], {type: mime});
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = filename;
  a.click();
  URL.revokeObjectURL(a.href);
}

async function sendFeedback(label) {
  if (!activeNode) return;
  const res = await fetch("/api/feedback", {
    method: "POST",
    headers: {"Content-Type": "application/json"},
    body: JSON.stringify({ artifact_id: activeNode.artifact_id, label, history_id: lastHistoryId }),
  });
  if (res.ok) {
    el("fbTpBtn").classList.toggle("active", label === "true_positive");
    el("fbFpBtn").classList.toggle("active", label === "false_positive");
    el("feedbackMsg").style.color = label === "true_positive" ? "#fca5a5" : "#86efac";
    el("feedbackMsg").textContent = `Saved feedback: ${label === "true_positive" ? "⚠ True Positive" : "✓ False Positive"}`;
  }
}

async function loadHistory() {
  const params = new URLSearchParams();
  const cid = el("activeClientSelect").value;
  if (cid) params.set("client_id", cid);
  const q = el("histSearch") ? el("histSearch").value.trim() : "";
  if (q) params.set("q", q);
  const v = el("histVerdict") ? el("histVerdict").value : "";
  if (v) params.set("verdict", v);
  const res = await fetch(`/api/history?${params.toString()}`);
  const data = await res.json();
  historyAll = data.items || [];
  historyPage = 1;
  renderHistoryPage();
}

async function selectCorrelation(hid, nodeEl) {
  document.querySelectorAll("#corrList .tree-node.active").forEach(n => n.classList.remove("active"));
  if (nodeEl) nodeEl.classList.add("active");
  await openHistory(hid, { preserveTab: true });
}

async function openHistory(hid, opts = {}) {
  const res = await fetch(`/api/history/${hid}`);
  if (!res.ok) return;
  const data = await res.json();
  lastFilePayload = null;
  showPage("triage");
  applyScanPayload(data, opts);
}

async function pushToMisp() {
  if (!lastRoot) return;
  el("feedbackMsg").style.color = "var(--muted)";
  el("feedbackMsg").textContent = "Pushing event to MISP…";
  try {
    const cid = el("activeClientSelect") ? el("activeClientSelect").value : "";
    const payload = { result: lastRoot };
    if (cid) payload.client_id = Number(cid);
    const res = await fetch("/api/misp/push", {
      method: "POST",
      headers: {"Content-Type": "application/json"},
      body: JSON.stringify(payload),
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || "MISP push failed");
    el("feedbackMsg").style.color = "#4ade80";
    el("feedbackMsg").textContent = `✓ Pushed to MISP Event #${data.event_id || "?"} (${data.attributes_pushed} IOCs, ${data.tags_pushed} tags)`;
  } catch (e) {
    el("feedbackMsg").style.color = "#f87171";
    el("feedbackMsg").textContent = `✗ MISP push failed: ${e.message}`;
  }
}

el("pushMispBtn").onclick = pushToMisp;
el("histFilterBtn").onclick = loadHistory;
el("clearHistoryBtn").onclick = async () => {
  const cid = el("activeClientSelect").value;
  const scope = cid ? "the selected client's" : "ALL";
  if (!confirm(`Clear ${scope} scan history and feedback? This cannot be undone.`)) return;
  const qs = cid ? `?client_id=${encodeURIComponent(cid)}` : "";
  const res = await fetch(`/api/history${qs}`, { method: "DELETE" });
  if (res.ok) loadHistory();
};
el("histSearch").addEventListener("keydown", e => { if (e.key === "Enter") loadHistory(); });

el("fbTpBtn").onclick = () => sendFeedback("true_positive");
el("fbFpBtn").onclick = () => sendFeedback("false_positive");
el("openHistoryBtn").onclick = () => showPage("history");
el("scanIndicatorBtn").onclick = scanIndicator;
el("scanTextBtn").onclick = scanRawText;
el("runDeepBtn").onclick = runDeepDiff;
function updateDetonateBtnLabel() {
  const sel = el("detonateEngineSelect");
  const btn = el("detonateAutoBtn");
  if (!sel || !btn) return;
  btn.textContent = sel.value === "auto" ? "Detonate (Auto)" : "Detonate";
}
el("detonateEngineSelect").onchange = updateDetonateBtnLabel;
updateDetonateBtnLabel();
el("detonateAutoBtn").onclick = () => runDetonation(el("detonateEngineSelect").value || "auto");
el("copyIocsBtn").onclick = () => navigator.clipboard && navigator.clipboard.writeText(lastIocs.defanged);
el("exportCsvIocsBtn").onclick = () => lastRoot && download(`${lastRoot.display_name}.iocs.csv`, lastIocs.csv, "text/csv");
el("exportStixIocsBtn").onclick = () => lastRoot && download(`${lastRoot.display_name}.stix.json`, lastIocs.stix, "application/json");
el("copyIocsOverviewBtn").onclick = () => navigator.clipboard && navigator.clipboard.writeText(lastIocs.defanged);
el("exportCsvOverviewBtn").onclick = () => lastRoot && download(`${lastRoot.display_name}.iocs.csv`, lastIocs.csv, "text/csv");
el("exportStixOverviewBtn").onclick = () => lastRoot && download(`${lastRoot.display_name}.stix.json`, lastIocs.stix, "application/json");

function copyWithFeedback(btnId, text) {
  if (!navigator.clipboard || !text) return;
  navigator.clipboard.writeText(text);
  const b = el(btnId);
  if (!b) return;
  const prev = b.textContent;
  b.textContent = "✓ Copied!";
  setTimeout(() => { b.textContent = prev; }, 1400);
}

function renderResponseKit(kit) {
  if (!kit) return;
  if (el("rkChecklist")) {
    el("rkChecklist").innerHTML = (kit.checklist || []).map(step => `<li>${escapeHtml(step)}</li>`).join("");
  }
  if (el("rkClientEmail")) el("rkClientEmail").textContent = kit.client_email || "";
  if (el("rkKql")) el("rkKql").textContent = kit.kql || "";
  if (el("rkSplunk")) el("rkSplunk").textContent = kit.splunk || "";
  if (el("rkWazuhDql")) el("rkWazuhDql").textContent = kit.wazuh_dql || "";
  if (el("rkM365Wrap")) {
    const hasM365 = Boolean(kit.m365_purge && kit.m365_purge.trim());
    el("rkM365Wrap").classList.toggle("hidden", !hasM365);
    if (el("rkM365")) el("rkM365").textContent = kit.m365_purge || "";
  }
  if (el("rkYara")) el("rkYara").textContent = kit.yara || "";
  if (el("rkSigma")) el("rkSigma").textContent = kit.sigma || "";
  if (el("rkWazuhRule")) el("rkWazuhRule").textContent = kit.wazuh_rule_xml || "";
  if (el("rkBlocklist")) el("rkBlocklist").textContent = kit.blocklist || "";
}

// Tabs
el("tabBtnOverview").onclick = () => switchTab("overview");
el("tabBtnIntel").onclick = () => switchTab("intel");
el("tabBtnSignals").onclick = () => switchTab("signals");
el("tabBtnForensics").onclick = () => switchTab("forensics");
el("tabBtnRespond").onclick = () => switchTab("respond");
el("tabBtnGraph").onclick = () => switchTab("graph");

// ---- Offline Forensics Tab ----
let lastForensicsStrings = null;

function renderForensicsStringsFiltered(query) {
  const box = el("forensicsStringsBody");
  if (!box || !lastForensicsStrings) return;
  const q = (query || "").trim().toLowerCase();
  const catLabels = {
    urls_and_ips: "URLs & IPs",
    registry_keys: "Registry Keys",
    commands_and_lolbins: "Shell / LOLBin Commands",
    file_paths: "File & System Paths",
    crypto_wallets: "Crypto Wallets",
    anti_vm_debug: "Anti-VM / Anti-Debug",
  };
  const cats = lastForensicsStrings.categories || {};
  const blocks = [];
  Object.entries(cats).forEach(([k, items]) => {
    const filtered = q ? items.filter(s => s.toLowerCase().includes(q)) : items;
    if (!filtered.length) return;
    blocks.push(`
      <details class="intel-box" open>
        <summary>${escapeHtml(catLabels[k] || k)} (${filtered.length})</summary>
        <div class="intel-body">${filtered.map(s => `<div><code>${escapeHtml(s)}</code></div>`).join("")}</div>
      </details>`);
  });
  const samples = (lastForensicsStrings.sample_strings || []).filter(s => !q || s.toLowerCase().includes(q));
  if (samples.length) {
    blocks.push(`
      <details class="intel-box">
        <summary>Sample Readable Strings (${samples.length})</summary>
        <div class="intel-body">${samples.map(s => `<div><code>${escapeHtml(s)}</code></div>`).join("")}</div>
      </details>`);
  }
  box.innerHTML = blocks.join("") || `<div class="status-line">No strings match "${escapeHtml(query)}".</div>`;
}

if (el("stringsSearchInput")) {
  el("stringsSearchInput").oninput = e => renderForensicsStringsFiltered(e.target.value);
}

function renderForensicsTab(node) {
  const f = (node && node.metadata && node.metadata.forensics) || {};
  const sims = f.similar_samples || [];
  const layers = f.decoded_layers || [];
  const cs = f.categorized_strings || null;

  let badgeCount = sims.length + layers.length + (cs && cs.categories ? Object.keys(cs.categories).length : 0);
  if (el("tabForensicsCount")) el("tabForensicsCount").textContent = String(badgeCount);

  if (sims.length) {
    el("forensicsSimCard").classList.remove("hidden");
    el("forensicsSimList").innerHTML = sims.map(s => `
      <div class="tree-node" onclick="openHistory(${s.history_id})">
        <div>
          <strong>${escapeHtml(s.display_name)}</strong>
          <span class="pill" style="color:#93c5fd;">${Math.round(s.similarity * 100)}% ${escapeHtml(s.match_type)}</span>
          <span class="pill">${escapeHtml(s.client_name || "Default")}</span>
        </div>
        <span class="pill" style="color:${s.verdict === "MALICIOUS" ? "#ef4444" : (s.verdict === "HIGH_RISK" ? "#f97316" : "#fbbf24")};">${escapeHtml(s.verdict)}</span>
      </div>`).join("");
  } else {
    el("forensicsSimCard").classList.add("hidden");
  }

  if (layers.length) {
    el("forensicsLayersCard").classList.remove("hidden");
    el("forensicsLayersList").innerHTML = layers.map((l, idx) => `
      <div style="background:var(--panel-2);border:1px solid var(--border);border-radius:8px;padding:10px 12px;">
        <div class="row" style="justify-content:space-between;margin-bottom:6px;">
          <strong style="font-size:12.5px;">Layer ${escapeHtml(l.layer)} — <code>${escapeHtml(l.method)}</code></strong>
          <button class="secondary" type="button" style="padding:3px 9px;font-size:11px;" id="copyLayerBtn_${idx}">Copy</button>
        </div>
        <pre class="sb-term" style="max-height:220px;overflow:auto;">${escapeHtml(l.preview)}</pre>
      </div>`).join("");
    layers.forEach((l, idx) => {
      const b = el(`copyLayerBtn_${idx}`);
      if (b) b.onclick = () => copyWithFeedback(`copyLayerBtn_${idx}`, l.preview);
    });
  } else {
    el("forensicsLayersCard").classList.add("hidden");
  }

  if (cs && (Object.keys(cs.categories || {}).length || (cs.sample_strings || []).length)) {
    lastForensicsStrings = cs;
    el("forensicsStringsCard").classList.remove("hidden");
    el("forensicsStringsMeta").textContent = `${cs.total_extracted || 0} total strings extracted (${cs.utf16_count || 0} UTF-16LE wide strings)`;
    if (el("stringsSearchInput")) el("stringsSearchInput").value = "";
    renderForensicsStringsFiltered("");
  } else {
    lastForensicsStrings = null;
    el("forensicsStringsCard").classList.add("hidden");
  }

  const anyShown = sims.length > 0 || layers.length > 0 || Boolean(lastForensicsStrings);
  if (el("forensicsEmptyMsg")) el("forensicsEmptyMsg").classList.toggle("hidden", anyShown);
}

// ---- Interactive SVG Attack-Chain Graph ----
function _ttpObj(id, name, tactic) {
  const path = id.replace(".", "/");
  return { id, name, tactic, url: `https://attack.mitre.org/techniques/${path}/` };
}

function _mapCapabilityTtp(cap) {
  const c = String(cap || "").toLowerCase();
  if (c.includes("inject") || c.includes("hollow")) return _ttpObj("T1055", "Process Injection", "Defense Evasion / Privilege Escalation");
  if (c.includes("anti") || c.includes("debug") || c.includes("vm") || c.includes("evasion")) return _ttpObj("T1497", "Virtualization/Sandbox Evasion", "Defense Evasion");
  if (c.includes("persist") || c.includes("registry") || c.includes("service")) return _ttpObj("T1547", "Boot or Logon Autostart Execution", "Persistence");
  if (c.includes("net") || c.includes("http") || c.includes("socket") || c.includes("c2")) return _ttpObj("T1071", "Application Layer Protocol", "Command & Control");
  if (c.includes("crypt") || c.includes("ransom")) return _ttpObj("T1486", "Data Encrypted for Impact", "Impact");
  if (c.includes("cred") || c.includes("lsass") || c.includes("keylog")) return _ttpObj("T1003", "OS Credential Dumping", "Credential Access");
  if (c.includes("exec") || c.includes("shell") || c.includes("proc")) return _ttpObj("T1059", "Command and Scripting Interpreter", "Execution");
  return _ttpObj("T1204", "User Execution", "Execution");
}

function _defangClient(val) {
  return String(val || "").replace(/^http/i, m => m.toLowerCase() === "https" ? "hxxps" : "hxxp").replace(/\./g, "[.]");
}

function renderAttackGraph(root, iocs, corrs) {
  const wrap = el("attackGraphWrap");
  const insp = el("graphInspector");
  if (!wrap || !root) return;
  const cols = [[], [], [], [], []]; // 0: Root, 1: Children, 2: Execution/Behavior, 3: IOCs, 4: Correlated Scans
  const edges = [];

  const meta = root.metadata || {};
  const sb = meta.sandbox_report || null;
  const vtb = meta.vt_behaviour || null;
  const pcapSum = meta.pcap_summary || null;
  const bp = meta.binary_profile || null;

  const rootSigs = (root.signals || []).filter(s => s.direction === "malicious").slice(0, 4);
  const rootId = "root_0";
  cols[0].push({
    id: rootId,
    stage: "Initial Artifact",
    title: root.display_name || "Artifact",
    sub: `${root.artifact_type} • ${Number(root.risk_score).toFixed(2)} ${root.verdict}`,
    color: riskColor(root.risk_score),
    ttp: root.artifact_type === "email"
      ? _ttpObj("T1566", "Phishing", "Initial Access")
      : _ttpObj("T1204.002", "Malicious File", "Execution"),
    summary: `Primary triaged ${root.artifact_type} artifact scored ${Number(root.risk_score).toFixed(2)}/10 (${root.verdict}) with ${Math.round(Number(root.confidence || 0) * 100)}% confidence.`,
    fields: [
      ["Artifact ID", root.artifact_id || "—"],
      ["Recommended Action", root.recommended_action || "—"],
      ["SHA-256", meta.sha256 || "—"],
      ["Top Signals", rootSigs.length ? rootSigs.map(s => s.title).join(" • ") : "No malicious signals"],
    ],
    actions: [
      { label: "Inspect Signals", fn: () => { renderNode(root); switchTab("signals"); } },
      { label: "Respond & Hunt", fn: () => switchTab("respond") },
    ],
  });

  // Col 1: Nested children
  (root.children || []).slice(0, 6).forEach((ch, idx) => {
    const cid = `child_${idx}`;
    const chSigs = (ch.signals || []).filter(s => s.direction === "malicious").slice(0, 3);
    cols[1].push({
      id: cid,
      stage: "Embedded / Extracted Artifact",
      title: ch.display_name || "child",
      sub: `${ch.artifact_type} • ${Number(ch.risk_score).toFixed(2)} ${ch.verdict}`,
      color: riskColor(ch.risk_score),
      ttp: ch.artifact_type === "url"
        ? _ttpObj("T1566.002", "Spearphishing Link", "Initial Access")
        : _ttpObj("T1566.001", "Spearphishing Attachment", "Initial Access"),
      summary: `Extracted child ${ch.artifact_type} (${ch.relation || "embedded"}) from ${root.display_name}. Scored ${Number(ch.risk_score).toFixed(2)}/10 (${ch.verdict}).`,
      fields: [
        ["Relation", ch.relation || "embedded"],
        ["Artifact Type", ch.artifact_type || "unknown"],
        ["SHA-256 / ID", (ch.metadata && ch.metadata.sha256) || ch.artifact_id || "—"],
        ["Key Signals", chSigs.length ? chSigs.map(s => s.title).join(" • ") : "None"],
      ],
      actions: [
        { label: "Focus Child Node", fn: () => { renderNode(ch); switchTab("overview"); } },
        { label: "View Child Signals", fn: () => { renderNode(ch); switchTab("signals"); } },
      ],
    });
    edges.push([rootId, cid]);
  });

  // Col 2: Behavior telemetry (Local/Cloud Sandbox + FakeNet + VT passive sandbox + PCAP + static binary capabilities)
  const sbParent = cols[1].length ? cols[1][0].id : rootId;
  const behItems = [];
  const behSeen = new Set();
  const addBeh = (item) => {
    const key = `${item.sub}:${item.title}`;
    if (!item.title || behSeen.has(key) || behItems.length >= 9) return;
    behSeen.add(key);
    behItems.push(item);
  };

  if (sb) {
    (sb.registry_keys || []).slice(0, 2).forEach(x => addBeh({
      title: x, sub: "Registry Persistence", color: "#f97316",
      ttp: _ttpObj("T1547.001", "Registry Run Keys / Startup Folder", "Persistence"),
      summary: `Sandbox observed access/modification to a Windows persistence registry path during ${sb.engine} execution.`,
      fields: [["Registry Key", x], ["Engine", sb.engine || "sandbox"], ["Target Runtime", sb.runtime || "—"]],
      actions: [{ label: "View Sandbox Details", fn: () => switchTab("overview") }, { label: "Copy Key", copy: x }],
    }));
    if (sb.fakenet) {
      (sb.fakenet.http_requests || []).slice(0, 3).forEach(r => {
        const fullUrl = `${r.proto || "http"}://${r.host || r.orig_dst || ""}${r.uri || "/"}`;
        const isPost = ["POST", "PUT"].includes(String(r.method || "").toUpperCase());
        addBeh({
          title: `${r.method || "GET"} ${r.host || r.orig_dst || ""}${r.uri || "/"}`,
          sub: `FakeNet ${String(r.proto || "http").toUpperCase()}`,
          color: "#ef4444",
          ttp: isPost
            ? _ttpObj("T1041", "Exfiltration Over C2 Channel", "Exfiltration")
            : _ttpObj("T1071.001", "Application Layer Protocol: Web Protocols", "Command & Control"),
          summary: isPost
            ? `Zero-egress FakeNet intercepted and decrypted an outbound ${String(r.proto || "http").toUpperCase()} ${r.method} request carrying payload/exfil data.`
            : `Zero-egress FakeNet intercepted an outbound ${String(r.proto || "http").toUpperCase()} ${r.method || "GET"} request (likely C2 check-in or stage-2 payload fetch).`,
          fields: [
            ["Full URL", fullUrl],
            ["Original Dest (SO_ORIGINAL_DST)", r.orig_dst || "—"],
            ["User-Agent", r.user_agent || "—"],
            ["TLS SNI / Status", `${r.sni || "—"} • HTTP ${r.status || "—"}`],
          ],
          raw: r.body_preview ? `Decrypted Request Body:\n${r.body_preview}` : "",
          actions: [
            { label: "Copy Defanged URL", copy: _defangClient(fullUrl) },
            { label: "View Sandbox Telemetry", fn: () => switchTab("overview") },
          ],
        });
      });
      (sb.fakenet.raw_beacons || []).slice(0, 2).forEach(b => addBeh({
        title: b.orig_dst || "raw_beacon", sub: `FakeNet ${b.proto}`, color: "#f97316",
        ttp: _ttpObj("T1095", "Non-Application Layer Protocol", "Command & Control"),
        summary: `Transparent iptables redirect captured a raw ${b.proto} C2 beacon sent directly to a hardcoded IP/port.`,
        fields: [["Target IP:Port", b.orig_dst || "—"], ["Protocol", b.proto || "tcp_raw"], ["Payload Size", `${b.bytes || 0} bytes`]],
        raw: b.payload_ascii ? `Captured Beacon Payload (ASCII):\n${b.payload_ascii}` : "",
        actions: [{ label: "Copy Target", copy: b.orig_dst || "" }, { label: "View Sandbox Details", fn: () => switchTab("overview") }],
      }));
      (sb.fakenet.irc_sessions || []).slice(0, 1).forEach(s => addBeh({
        title: `${s.orig_dst} (${(s.channels || []).join(",") || s.nick || "IRC"})`, sub: "FakeNet IRC Botnet", color: "#ef4444",
        ttp: _ttpObj("T1071.001", "Application Layer Protocol (IRC C2)", "Command & Control"),
        summary: "Simulated IRC server captured botnet registration/channel join commands.",
        fields: [["Server", s.orig_dst || "—"], ["Nick", s.nick || "—"], ["Channels", (s.channels || []).join(", ") || "—"]],
        raw: (s.messages || []).join("\n"),
        actions: [{ label: "View Sandbox Details", fn: () => switchTab("overview") }],
      }));
      (sb.fakenet.smtp_sessions || []).slice(0, 1).forEach(s => addBeh({
        title: s.orig_dst || "SMTP", sub: "FakeNet SMTP", color: "#f97316",
        ttp: _ttpObj("T1071.003", "Mail Protocols", "Command & Control / Exfiltration"),
        summary: "Simulated SMTP server captured outbound email/credential exfiltration attempt.",
        fields: [["Server", s.orig_dst || "—"], ["MAIL FROM", s.mail_from || "—"], ["RCPT TO", (s.rcpt_to || []).join(", ") || "—"]],
        raw: s.data_preview || (s.commands || []).join("\n"),
        actions: [{ label: "View Sandbox Details", fn: () => switchTab("overview") }],
      }));
      (sb.fakenet.dns_queries || []).slice(0, 2).forEach(q => addBeh({
        title: q.qname, sub: `FakeNet DNS (${q.qtype || "A"})`, color: "#38bdf8",
        ttp: _ttpObj("T1071.004", "Application Layer Protocol: DNS", "Command & Control"),
        summary: `Simulated DNS resolved ${q.qtype || "A"} query for ${q.qname} inside the zero-egress sandbox.`,
        fields: [["Queried Domain", q.qname], ["Record Type", q.qtype || "A"], ["Simulated Reply", "198.51.100.10 (TEST-NET-2)"]],
        actions: [{ label: "Copy Defanged", copy: _defangClient(q.qname) }, { label: "View Sandbox Details", fn: () => switchTab("overview") }],
      }));
    }
    (sb.network_attempts || []).slice(0, 2).forEach(x => addBeh({
      title: x, sub: "Blocked Network", color: "#ef4444",
      ttp: _ttpObj("T1071", "Application Layer Protocol", "Command & Control"),
      summary: "Sample attempted outbound network connection during air-gapped detonation (blocked by network=none).",
      fields: [["Observed Attempt", x], ["Isolation", "Air-Gapped (--network=none)"]],
      actions: [{ label: "View Sandbox Details", fn: () => switchTab("overview") }],
    }));
    (sb.processes || []).slice(0, 2).forEach(x => addBeh({
      title: x, sub: `Process (${sb.engine})`, color: "#fbbf24",
      ttp: _ttpObj("T1059", "Command and Scripting Interpreter", "Execution"),
      summary: `Child process spawned during ${sb.engine} detonation.`,
      fields: [["Process / Command", x], ["Engine", sb.engine || "sandbox"], ["Exit Code", String(sb.exit_code ?? "—")]],
      actions: [{ label: "Copy Command", copy: x }, { label: "View Sandbox Details", fn: () => switchTab("overview") }],
    }));
    (sb.suspicious_indicators || []).slice(0, 2).forEach(x => addBeh({
      title: x, sub: "Runtime Hit", color: "#f59e0b",
      ttp: _ttpObj("T1059", "Command and Scripting Interpreter", "Execution"),
      summary: "Suspicious runtime command, LOLBin, or sensitive path indicator observed in sandbox trace.",
      fields: [["Indicator", x], ["Engine", sb.engine || "sandbox"]],
      actions: [{ label: "View Sandbox Details", fn: () => switchTab("overview") }],
    }));
    ((sb.pcap && sb.pcap.endpoints) || []).slice(0, 2).forEach(x => addBeh({
      title: x, sub: "PCAP Endpoint", color: "#38bdf8",
      ttp: _ttpObj("T1095", "Non-Application Layer Protocol", "Command & Control"),
      summary: "Network flow endpoint captured in Wireshark PCAP during sandbox execution.",
      fields: [["Endpoint", x], ["PCAP Packets", String((sb.pcap && sb.pcap.packets) || 0)]],
      actions: [{ label: "Copy Endpoint", copy: x }, { label: "View Sandbox Details", fn: () => switchTab("overview") }],
    }));
  }
  if (vtb) {
    (vtb.processes_created || []).slice(0, 2).forEach(x => addBeh({
      title: x, sub: "VT Sandbox Process", color: "#a78bfa",
      ttp: _ttpObj("T1059", "Command and Scripting Interpreter", "Execution"),
      summary: "Process creation observed passively in VirusTotal cloud sandbox telemetry.",
      fields: [["Process", x], ["Source", "VirusTotal Behaviour API"]],
      actions: [{ label: "Copy Process", copy: x }],
    }));
    (vtb.dns_lookups || []).slice(0, 2).forEach(x => addBeh({
      title: x, sub: "VT Sandbox DNS", color: "#c084fc",
      ttp: _ttpObj("T1071.004", "DNS", "Command & Control"),
      summary: "Domain resolution observed passively in VirusTotal cloud sandbox telemetry.",
      fields: [["Domain", x], ["Source", "VirusTotal Behaviour API"]],
      actions: [{ label: "Copy Defanged", copy: _defangClient(x) }],
    }));
    (vtb.files_written || []).slice(0, 2).forEach(x => addBeh({
      title: x, sub: "VT Dropped File", color: "#a78bfa",
      ttp: _ttpObj("T1105", "Ingress Tool Transfer", "Command & Control"),
      summary: "File write/drop observed in VirusTotal cloud sandbox telemetry.",
      fields: [["File Path", x], ["Source", "VirusTotal Behaviour API"]],
      actions: [{ label: "Copy Path", copy: x }],
    }));
  }
  if (pcapSum) {
    (pcapSum.payload_downloads || []).slice(0, 2).forEach(x => addBeh({
      title: x, sub: "PCAP HTTP Download", color: "#ef4444",
      ttp: _ttpObj("T1105", "Ingress Tool Transfer", "Command & Control"),
      summary: "Suspicious executable or script download extracted from uploaded PCAP capture.",
      fields: [["Download URL", x], ["Source", "PCAP Analyzer"]],
      actions: [{ label: "Copy Defanged", copy: _defangClient(x) }],
    }));
    (pcapSum.suspicious_ports || []).slice(0, 2).forEach(x => addBeh({
      title: x, sub: "PCAP C2 Port", color: "#f97316",
      ttp: _ttpObj("T1571", "Non-Standard Port", "Command & Control"),
      summary: "Traffic observed on a known C2 / rat / mining port inside the PCAP.",
      fields: [["Endpoint / Port", x], ["Source", "PCAP Analyzer"]],
      actions: [{ label: "Copy Value", copy: x }],
    }));
    (pcapSum.tls_sni || []).slice(0, 2).forEach(x => addBeh({
      title: x, sub: "PCAP TLS SNI", color: "#38bdf8",
      ttp: _ttpObj("T1573", "Encrypted Channel", "Command & Control"),
      summary: "TLS Server Name Indication (SNI) extracted from ClientHello in PCAP.",
      fields: [["TLS SNI Host", x], ["Source", "PCAP Analyzer"]],
      actions: [{ label: "Copy Defanged", copy: _defangClient(x) }],
    }));
    (pcapSum.dns_queries || []).slice(0, 2).forEach(x => addBeh({
      title: x, sub: "PCAP DNS Query", color: "#38bdf8",
      ttp: _ttpObj("T1071.004", "DNS", "Command & Control"),
      summary: "DNS query extracted from uploaded PCAP.",
      fields: [["Domain", x], ["Source", "PCAP Analyzer"]],
      actions: [{ label: "Copy Defanged", copy: _defangClient(x) }],
    }));
  }
  if (!behItems.length && bp && bp.capabilities) {
    Object.entries(bp.capabilities).slice(0, 4).forEach(([cap, apis]) => addBeh({
      title: cap, sub: "Static Capability", color: "#fbbf24",
      ttp: _mapCapabilityTtp(cap),
      summary: `Static import/symbol analysis detected "${cap}" capability in the binary's import table.`,
      fields: [["Capability", cap], ["Matched APIs / Imports", Array.isArray(apis) ? apis.slice(0, 10).join(", ") : String(apis)]],
      actions: [{ label: "View Binary Profile", fn: () => switchTab("intel") }],
    }));
  }
  if (!behItems.length && sb) {
    addBeh({
      title: sb.engine || "sandbox", sub: `Verdict: ${sb.verdict || "done"}`, color: "#22c55e",
      ttp: null,
      summary: sb.summary || "Sandbox execution completed with no suspicious runtime indicators.",
      fields: [["Engine", sb.engine || "sandbox"], ["Exit Code", String(sb.exit_code ?? "—")]],
      actions: [{ label: "View Sandbox Details", fn: () => switchTab("overview") }],
    });
  }
  behItems.forEach((it, idx) => {
    const sid = `sb_${idx}`;
    cols[2].push({ id: sid, stage: "Execution & Behavior", ...it });
    edges.push([sbParent, sid]);
  });

  // Col 3: Key IOCs
  const iocList = [
    ...(iocs.domains || []).slice(0, 3).map(v => ({ t: v, s: "Domain", ttp: _ttpObj("T1583.001", "Acquire Infrastructure: Domains", "Resource Development") })),
    ...(iocs.ips || []).slice(0, 3).map(v => ({ t: v, s: "IP Address", ttp: _ttpObj("T1071", "Command & Control Infrastructure", "Command & Control") })),
    ...(iocs.senders || []).slice(0, 2).map(v => ({ t: v, s: "Sender", ttp: _ttpObj("T1566", "Phishing Sender Identity", "Initial Access") })),
  ].slice(0, 6);
  const iocParent = cols[2].length ? cols[2][0].id : (cols[1].length ? cols[1][0].id : rootId);
  iocList.forEach((it, idx) => {
    const iid = `ioc_${idx}`;
    cols[3].push({
      id: iid,
      stage: "Extracted IOC",
      title: it.t,
      sub: it.s,
      color: "#60a5fa",
      ttp: it.ttp,
      summary: `Extracted ${it.s.toLowerCase()} indicator associated with this artifact chain. Ready to block or hunt via Respond & Hunt.`,
      fields: [
        ["Indicator Type", it.s],
        ["Raw Value", it.t],
        ["Defanged (Safe to Share)", _defangClient(it.t)],
      ],
      actions: [
        { label: "Copy Defanged", copy: _defangClient(it.t) },
        { label: "Copy Raw", copy: it.t },
        { label: "Hunt in Respond Tab", fn: () => switchTab("respond") },
      ],
    });
    edges.push([iocParent, iid]);
  });

  // Col 4: Correlated scans
  (corrs || []).slice(0, 5).forEach((c, idx) => {
    const crid = `corr_${idx}`;
    cols[4].push({
      id: crid,
      stage: "Campaign Correlation",
      title: c.display_name,
      sub: `${c.client_name || "Default"} • ${Number(c.risk_score).toFixed(2)} ${c.verdict}`,
      color: c.cross_client ? "#f97316" : riskColor(c.risk_score),
      ttp: _ttpObj("T1587", "Shared Campaign Infrastructure", "Resource Development"),
      summary: c.cross_client
        ? `Cross-client campaign match! Shares indicators with a prior scan in client "${c.client_name || "Default"}".`
        : `Correlated prior scan sharing IOCs with this artifact.`,
      fields: [
        ["History ID", `#${c.history_id}`],
        ["Client", c.client_name || "Default"],
        ["Risk / Verdict", `${Number(c.risk_score).toFixed(2)} (${c.verdict})`],
        ["Shared Indicators", (c.shared_indicators || []).join(", ") || "—"],
      ],
      actions: [
        { label: "Open Correlated Scan", fn: () => openHistory(c.history_id) },
      ],
    });
    edges.push([cols[3].length ? cols[3][0].id : rootId, crid]);
  });

  // Compact non-empty columns
  const colLabels = ["Root Artifact", "Attachments / Children", "Execution & Telemetry", "Extracted IOCs", "Campaign Correlation"];
  const activeCols = cols.map((items, i) => ({ label: colLabels[i], items })).filter(c => c.items.length > 0);
  const nodeW = 222, nodeH = 62, colGap = 60, rowGap = 16, padX = 20, padY = 42;
  const maxRows = Math.max(1, ...activeCols.map(c => c.items.length));
  const svgW = Math.max(700, padX * 2 + activeCols.length * nodeW + (activeCols.length - 1) * colGap);
  const svgH = Math.max(250, padY + maxRows * (nodeH + rowGap) + 24);

  const pos = {};
  const nodeMap = {};
  activeCols.forEach((col, ci) => {
    const x = padX + ci * (nodeW + colGap);
    const totalH = col.items.length * nodeH + (col.items.length - 1) * rowGap;
    const startY = padY + Math.max(0, (svgH - padY - 20 - totalH) / 2);
    col.items.forEach((n, ri) => {
      pos[n.id] = { x, y: startY + ri * (nodeH + rowGap) };
      nodeMap[n.id] = n;
    });
  });

  const trunc = (s, n) => (String(s).length > n ? String(s).slice(0, n - 1) + "…" : String(s));
  const colHeaders = activeCols.map((col, ci) => {
    const x = padX + ci * (nodeW + colGap);
    return `<text x="${x}" y="24" fill="#8b95a8" font-size="11" font-weight="700" font-family="system-ui,sans-serif">${escapeHtml(col.label.toUpperCase())}</text>`;
  }).join("");

  const edgeSvg = edges.map(([a, b]) => {
    const pa = pos[a], pb = pos[b];
    if (!pa || !pb) return "";
    const x1 = pa.x + nodeW, y1 = pa.y + nodeH / 2;
    const x2 = pb.x, y2 = pb.y + nodeH / 2;
    const mx = (x1 + x2) / 2;
    return `<path class="graph-edge" data-from="${a}" data-to="${b}" d="M ${x1} ${y1} C ${mx} ${y1}, ${mx} ${y2}, ${x2} ${y2}" fill="none" stroke="#3a445c" stroke-width="1.6" marker-end="url(#arrowHead)" />`;
  }).join("");

  const nodeSvg = Object.values(nodeMap).map(n => {
    const p = pos[n.id];
    const ttpTag = n.ttp
      ? `<text x="${p.x + 14}" y="${p.y + 53}" fill="#fdba74" font-size="10" font-weight="600" font-family="ui-monospace,monospace">${escapeHtml(n.ttp.id)} • ${escapeHtml(trunc(n.ttp.tactic, 22))}</text>`
      : "";
    return `
      <g class="graph-node" data-gid="${n.id}">
        <rect x="${p.x}" y="${p.y}" width="${nodeW}" height="${nodeH}" rx="9" fill="#171a23" stroke="${n.color}" stroke-width="1.4" />
        <rect x="${p.x}" y="${p.y}" width="5" height="${nodeH}" rx="2" fill="${n.color}" />
        <text x="${p.x + 14}" y="${p.y + 20}" fill="#e6ebf5" font-size="12" font-weight="700" font-family="system-ui,sans-serif">${escapeHtml(trunc(n.title, 26))}</text>
        <text x="${p.x + 14}" y="${p.y + 37}" fill="#8b95a8" font-size="11" font-family="system-ui,sans-serif">${escapeHtml(trunc(n.sub, 30))}</text>
        ${ttpTag}
      </g>`;
  }).join("");

  wrap.innerHTML = `
    <svg id="attackGraphSvg" xmlns="http://www.w3.org/2000/svg" width="${svgW}" height="${svgH}" viewBox="0 0 ${svgW} ${svgH}">
      <defs>
        <marker id="arrowHead" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
          <path d="M 0 1 L 10 5 L 0 9 z" fill="#4f8cff" />
        </marker>
      </defs>
      ${colHeaders}
      ${edgeSvg}
      ${nodeSvg}
    </svg>`;

  function selectGraphNode(gid) {
    const n = nodeMap[gid];
    if (!n || !insp) return;
    wrap.querySelectorAll(".graph-node.selected").forEach(elNode => elNode.classList.remove("selected"));
    wrap.querySelectorAll(".graph-edge.active").forEach(elEdge => elEdge.classList.remove("active"));
    const targetEl = wrap.querySelector(`.graph-node[data-gid="${gid}"]`);
    if (targetEl) targetEl.classList.add("selected");
    wrap.querySelectorAll(`.graph-edge[data-from="${gid}"], .graph-edge[data-to="${gid}"]`).forEach(e => e.classList.add("active"));

    const ttpHtml = n.ttp
      ? `<a class="pill" style="text-decoration:none;color:#fed7aa;border-color:#f97316;background:rgba(249,115,22,0.16);font-size:11.5px;" href="${escapeHtml(n.ttp.url)}" target="_blank" rel="noopener noreferrer">🔥 ${escapeHtml(n.ttp.id)} — ${escapeHtml(n.ttp.name)} (${escapeHtml(n.ttp.tactic)}) ↗</a>`
      : "";
    const fieldsHtml = (n.fields || []).map(([k, v]) => `
      <div class="graph-insp-kv">
        <strong>${escapeHtml(k)}</strong>
        <code>${escapeHtml(v)}</code>
      </div>`).join("");
    const rawHtml = n.raw
      ? `<pre class="sb-term" style="margin:0;max-height:140px;overflow:auto;">${escapeHtml(n.raw)}</pre>`
      : "";
    const actHtml = (n.actions || []).map((a, idx) => `<button class="secondary" type="button" data-gact="${idx}" style="padding:5px 11px;font-size:12px;">${escapeHtml(a.label)}</button>`).join("");

    insp.classList.remove("hidden");
    insp.innerHTML = `
      <div class="row" style="justify-content:space-between;align-items:flex-start;gap:10px;">
        <div>
          <div class="row" style="gap:6px;margin-bottom:4px;">
            <span class="pill" style="font-size:10.5px;color:${n.color};border-color:${n.color};">${escapeHtml(n.stage || "Node")}</span>
            ${ttpHtml}
          </div>
          <div style="font-size:15px;font-weight:700;word-break:break-all;">${escapeHtml(n.title)}</div>
          <div style="font-size:12.5px;color:var(--muted);margin-top:3px;line-height:1.45;">${escapeHtml(n.summary || "")}</div>
        </div>
        <div class="row" style="gap:6px;flex-shrink:0;">${actHtml}</div>
      </div>
      ${fieldsHtml ? `<div class="graph-insp-grid">${fieldsHtml}</div>` : ""}
      ${rawHtml}
    `;
    insp.querySelectorAll("[data-gact]").forEach(btn => {
      const act = (n.actions || [])[Number(btn.dataset.gact)];
      if (!act) return;
      btn.onclick = () => {
        if (act.copy !== undefined) {
          if (navigator.clipboard) navigator.clipboard.writeText(act.copy);
          const prev = btn.textContent;
          btn.textContent = "✓ Copied";
          setTimeout(() => { btn.textContent = prev; }, 1200);
        } else if (act.fn) {
          act.fn();
        }
      };
    });
  }

  wrap.querySelectorAll(".graph-node").forEach(g => {
    g.onclick = () => selectGraphNode(g.dataset.gid);
  });

  // Pre-select the first behavior node if present, otherwise the root artifact, so context is immediately visible
  const defaultSel = (cols[2].length && cols[2][0].id) || rootId;
  selectGraphNode(defaultSel);
}

el("dlGraphSvgBtn").onclick = () => {
  const svg = el("attackGraphSvg");
  if (!svg) return;
  download(`${(lastRoot && lastRoot.display_name) || "attack"}_graph.svg`, svg.outerHTML, "image/svg+xml");
};

// ---- Dedicated Incident Cases Page ----
let activeCaseId = null;
let activeCaseTab = "overview";
let activeCaseData = null;

function showPage(page) {
  const pages = [
    ["triage", "triagePage", "openTriageBtn"],
    ["cases", "casesPage", "openCasesBtn"],
    ["history", "historyPage", "openHistoryBtn"],
    ["clients", "clientsPage", "openClientsBtn"],
  ];
  pages.forEach(([key, pageId, btnId]) => {
    const active = key === page;
    if (el(pageId)) el(pageId).classList.toggle("hidden", !active);
    if (el(btnId)) el(btnId).classList.toggle("nav-active", active);
  });
  if (page === "cases") {
    el("casesMsg").textContent = "";
    loadCasesList();
  } else if (page === "history") {
    loadHistory();
  } else if (page === "clients") {
    el("clientsMsg").textContent = "";
    loadClients();
  }
}

async function loadCasesList() {
  const res = await fetch("/api/cases");
  const data = await res.json();
  const statusFilter = el("caseStatusFilter") ? el("caseStatusFilter").value : "";
  const allCases = data.cases || [];
  const cases = statusFilter ? allCases.filter(c => c.status === statusFilter) : allCases;
  if (el("casesCountBadge")) el("casesCountBadge").textContent = String(cases.length);
  el("casesList").innerHTML = cases.length
    ? cases.map(c => `
      <div class="tree-node case-item${c.id === activeCaseId ? " active" : ""}" onclick="openCaseDetail(${c.id})" style="flex-direction:column;align-items:stretch;">
        <div class="row" style="justify-content:space-between;gap:6px;">
          <strong style="font-size:12.5px;line-height:1.25;">#${c.id} ${escapeHtml(c.title)}</strong>
          <span class="pill" style="font-size:10px;padding:1px 7px;">${escapeHtml(c.status)}</span>
        </div>
        <div class="row" style="justify-content:space-between;font-size:11px;color:var(--muted);gap:6px;">
          <span>${escapeHtml(c.severity)} • ${escapeHtml(c.client_name || "Default")}</span>
          <span>${c.scan_count || 0} artifact(s)${c.event_count ? ` • ${c.event_count} alert(s)${(c.event_occurrences && c.event_occurrences > c.event_count) ? ` (${c.event_occurrences}×)` : ""}` : ""}</span>
        </div>
      </div>`).join("")
    : `<div class="status-line">No incident cases match this filter.</div>`;

  // Auto-select first case if none is selected yet
  if (!activeCaseId && cases.length) {
    openCaseDetail(cases[0].id);
  }
}

async function openCaseDetail(caseId, keepTab = false) {
  activeCaseId = caseId;
  if (!keepTab) activeCaseTab = "overview";
  const res = await fetch(`/api/cases/${caseId}`);
  if (!res.ok || activeCaseId !== caseId) return;
  const { case: c } = await res.json();
  if (activeCaseId !== caseId) return;
  activeCaseData = c;
  loadCasesList();
  renderCaseWorkspace(c);
}

function switchCaseTab(tab) {
  activeCaseTab = tab;
  if (activeCaseData) renderCaseWorkspace(activeCaseData);
}

function renderCaseWorkspace(c) {
  if (el("caseEmptyState")) el("caseEmptyState").classList.add("hidden");
  const box = el("caseDetailBox");
  box.classList.remove("hidden");

  const scans = c.scans || [];
  const events = c.events || [];
  const assets = c.assets || [];
  const timeline = c.timeline || [];
  const tasks = c.tasks || [];
  const m = c.metrics || {};

  const assetStatusColor = st => {
    if (st === "remediated") return "#4ade80";
    if (st === "isolated" || st === "creds_reset") return "#38bdf8";
    return "#f87171";
  };

  let tabBody = "";

  if (activeCaseTab === "overview") {
    const scanRows = scans.length
      ? `<table>
          <thead><tr><th style="width:18%;">Time</th><th style="width:36%;">Artifact</th><th style="width:14%;">Type</th><th style="width:12%;">Risk</th><th style="width:14%;">Verdict</th><th style="width:6%;"></th></tr></thead>
          <tbody>
            ${scans.map(s => {
              const dt = s.ts ? new Date(Number(s.ts) * 1000).toLocaleString([], { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" }) : "—";
              return `
                <tr style="cursor:pointer;" onclick="showPage('triage');openHistory(${s.history_id})">
                  <td style="color:var(--muted);font-size:12px;">${escapeHtml(dt)}</td>
                  <td><strong>${escapeHtml(s.display_name)}</strong></td>
                  <td>${escapeHtml(s.artifact_type)}</td>
                  <td>${Number(s.risk_score).toFixed(2)}</td>
                  <td class="verdict-${s.verdict}">${escapeHtml(s.verdict)}</td>
                  <td><button class="secondary" type="button" style="padding:2px 7px;font-size:11px;" title="Unlink from case" onclick="event.stopPropagation();removeScanFromCase(${c.id},${s.history_id})">×</button></td>
                </tr>`;
            }).join("")}
          </tbody>
        </table>`
      : `<div class="status-line">No artifacts linked yet. Use <strong>Export / More ▾ → + Add to Incident Case</strong> on any scan result.</div>`;

    const eventSection = events.length
      ? `<div style="margin-bottom:18px;">
          <div class="metric-label" style="margin-bottom:8px;">SIEM Telemetry &amp; Raw Evidence (${events.length} unique${(c.event_occurrences && c.event_occurrences > events.length) ? ` • ${c.event_occurrences} total occurrences` : ""})</div>
          <div style="display:grid;gap:10px;">
            ${events.map(ev => {
              const occ = Number(ev.occurrences || 1);
              const lvl = Number(ev.rule_level || 0);
              const lvlColor = lvl >= 12 ? "#fca5a5" : (lvl >= 10 ? "#fdba74" : (lvl >= 7 ? "#fde68a" : "#93c5fd"));
              const mitreIds = (ev.mitre && Array.isArray(ev.mitre.id)) ? ev.mitre.id : [];
              const groups = Array.isArray(ev.rule_groups) ? ev.rule_groups : [];
              const userDisp = (ev.srcuser && ev.dstuser && ev.srcuser !== ev.dstuser)
                ? `${ev.srcuser} → ${ev.dstuser}`
                : (ev.username || ev.srcuser || ev.dstuser || "");
              const hostDisp = ev.agent_name + (ev.agent_ip ? ` (${ev.agent_ip})` : "") + (ev.agent_id ? ` #${ev.agent_id}` : "");
              const netDisp = (ev.srcip || ev.dstip) ? `${ev.srcip || "?"} → ${ev.dstip || "?"}` : "";
              return `
                <div style="background:var(--panel-2);border:1px solid var(--border);border-radius:8px;padding:11px 12px;display:grid;gap:6px;">
                  <div class="row" style="justify-content:space-between;gap:8px;flex-wrap:wrap;">
                    <div class="row" style="gap:6px;flex-wrap:wrap;">
                      <span class="pill" style="font-size:11px;color:${lvlColor};border-color:${lvlColor}55;">Rule ${escapeHtml(ev.rule_id || "?")} • Lvl ${lvl}</span>
                      ${occ > 1 ? `<span class="pill" style="font-size:11px;color:#fde68a;border-color:rgba(250,204,21,0.45);">×${occ} occurrences</span>` : ""}
                      <strong style="font-size:13px;">${escapeHtml(ev.rule_description || "Wazuh Alert")}</strong>
                    </div>
                    <div class="row" style="gap:6px;">
                      <button class="secondary" type="button" style="padding:3px 9px;font-size:11px;color:#93c5fd;" onclick="openRawEventModal(${c.id},${ev.id})">View Raw JSON</button>
                      <a class="pill" style="text-decoration:none;font-size:11px;padding:3px 8px;color:#86efac;" href="/api/cases/${c.id}/events/${ev.id}/raw?download=1">⬇ JSON</a>
                      <button class="secondary" type="button" style="padding:2px 7px;font-size:11px;" title="Remove event" onclick="deleteCaseEvent(${c.id},${ev.id})">×</button>
                    </div>
                  </div>
                  <div class="row" style="gap:14px;flex-wrap:wrap;font-size:12px;color:var(--muted);">
                    <span><strong>Host:</strong> <code style="color:var(--text);">${escapeHtml(hostDisp || "—")}</code></span>
                    ${userDisp ? `<span><strong>User:</strong> <code style="color:var(--text);">${escapeHtml(userDisp)}</code></span>` : ""}
                    ${netDisp ? `<span><strong>Network:</strong> <code style="color:var(--text);">${escapeHtml(netDisp)}</code></span>` : ""}
                    <span><strong>Last seen:</strong> <code>${escapeHtml(ev.last_seen || "—")}</code>${occ > 1 && ev.first_seen ? ` (first: <code>${escapeHtml(ev.first_seen)}</code>)` : ""}</span>
                  </div>
                  ${ev.command_line ? `<div style="font-size:12px;"><span style="color:var(--muted);">Command:</span> <code style="display:block;margin-top:3px;padding:6px 8px;background:var(--panel);border:1px solid var(--border);border-radius:6px;white-space:pre-wrap;word-break:break-all;color:#e2e8f0;">${escapeHtml(ev.command_line)}</code></div>` : ""}
                  ${ev.file_path || ev.sha256 || ev.md5 ? `<div style="font-size:12px;color:var(--muted);display:flex;gap:12px;flex-wrap:wrap;">
                    ${ev.file_path ? `<span><strong>Path:</strong> <code style="color:var(--text);">${escapeHtml(ev.file_path)}</code></span>` : ""}
                    ${ev.sha256 ? `<span><strong>SHA256:</strong> <code style="color:var(--text);">${escapeHtml(ev.sha256)}</code></span>` : ""}
                    ${ev.md5 ? `<span><strong>MD5:</strong> <code style="color:var(--text);">${escapeHtml(ev.md5)}</code></span>` : ""}
                  </div>` : ""}
                  ${ev.rootcheck_title ? `<div style="font-size:12px;"><span style="color:var(--muted);">Rootcheck / Finding:</span> <span>${escapeHtml(ev.rootcheck_title)}</span></div>` : ""}
                  ${ev.full_log ? `<div style="font-size:11.5px;color:var(--muted);font-family:monospace;background:var(--panel);padding:6px 8px;border-radius:6px;border:1px solid var(--border);white-space:pre-wrap;word-break:break-word;">${escapeHtml(ev.full_log)}</div>` : ""}
                  ${(mitreIds.length || groups.length) ? `<div class="row" style="gap:5px;flex-wrap:wrap;">
                    ${mitreIds.map(id => `<span class="pill" style="font-size:10.5px;color:#fca5a5;border-color:rgba(239,68,68,0.4);">MITRE ${escapeHtml(id)}</span>`).join("")}
                    ${groups.slice(0, 6).map(g => `<span class="pill" style="font-size:10.5px;">${escapeHtml(g)}</span>`).join("")}
                  </div>` : ""}
                </div>`;
            }).join("")}
          </div>
        </div>`
      : "";

    tabBody = `
      <div class="row" style="margin-bottom:14px;gap:12px;flex-wrap:wrap;">
        <div>
          <div class="metric-label" style="margin-bottom:4px;">Status</div>
          <select id="editCaseStatus" style="background:var(--panel-2);color:var(--text);border:1px solid var(--border);border-radius:8px;padding:7px 12px;font-size:13px;">
            ${["OPEN","INVESTIGATING","CONTAINED","CLOSED"].map(st => `<option value="${st}" ${c.status === st ? "selected" : ""}>${st}</option>`).join("")}
          </select>
        </div>
        <div>
          <div class="metric-label" style="margin-bottom:4px;">Severity</div>
          <select id="editCaseSev" style="background:var(--panel-2);color:var(--text);border:1px solid var(--border);border-radius:8px;padding:7px 12px;font-size:13px;">
            ${["LOW","MEDIUM","HIGH","CRITICAL"].map(sv => `<option value="${sv}" ${c.severity === sv ? "selected" : ""}>${sv}</option>`).join("")}
          </select>
        </div>
        <div style="flex:1;min-width:160px;">
          <div class="metric-label" style="margin-bottom:4px;">Lead Analyst / Incident Commander</div>
          <input id="editCaseLead" type="text" value="${escapeHtml(c.lead_analyst || "")}" placeholder="e.g. Alex (SOC L2)" style="width:100%;padding:7px 10px;font-size:13px;" />
        </div>
        <div style="flex:1;min-width:180px;">
          <div class="metric-label" style="margin-bottom:4px;">Initial Access Vector</div>
          <input id="editCaseVector" type="text" value="${escapeHtml(c.initial_access_vector || "")}" placeholder="e.g. Spearphish .eml / Compromised VPN" style="width:100%;padding:7px 10px;font-size:13px;" />
        </div>
        <div style="align-self:flex-end;">
          <button id="saveCaseDetailBtn" type="button" style="padding:8px 18px;font-size:13px;">Save Changes</button>
        </div>
      </div>

      <div style="margin-bottom:16px;">
        <div class="metric-label" style="margin-bottom:6px;">Executive / Analyst Investigation Notes</div>
        <textarea id="editCaseNotes" rows="5" placeholder="Document containment actions, scope summary, and client communications..." style="width:100%;background:var(--panel-2);color:var(--text);border:1px solid var(--border);border-radius:8px;padding:10px 12px;font-size:13px;line-height:1.5;">${escapeHtml(c.notes || "")}</textarea>
      </div>

      ${eventSection}

      <div>
        <div class="metric-label" style="margin-bottom:8px;">Scored Artifacts (${scans.length}) — click any row to inspect</div>
        ${scanRows}
      </div>`;
  } else if (activeCaseTab === "blast") {
    const assetRows = assets.length
      ? `<table>
          <thead><tr><th style="width:11%;">Type</th><th style="width:26%;">Identifier</th><th style="width:12%;">Criticality</th><th style="width:11%;">Privilege</th><th style="width:18%;">Containment</th><th style="width:17%;">Notes</th><th style="width:5%;"></th></tr></thead>
          <tbody>
            ${assets.map(a => `
              <tr>
                <td><span class="pill" style="font-size:11px;">${escapeHtml(a.asset_type)}</span></td>
                <td><strong><code>${escapeHtml(a.identifier)}</code></strong></td>
                <td><span class="pill" style="font-size:11px;${a.criticality === "crown_jewel" ? "color:#fca5a5;border-color:#ef4444;" : (a.criticality === "high" ? "color:#fdba74;" : "")}">${escapeHtml(a.criticality)}</span></td>
                <td><span class="pill" style="font-size:11px;${a.privilege !== "standard" ? "color:#fde68a;" : ""}">${escapeHtml(a.privilege)}</span></td>
                <td>
                  <select onchange="updateCaseAssetStatus(${c.id},${a.id},this.value)" style="background:var(--panel-2);color:${assetStatusColor(a.containment_status)};border:1px solid var(--border);border-radius:6px;padding:4px 7px;font-size:12px;font-weight:600;">
                    ${["uncontained","isolated","creds_reset","remediated"].map(st => `<option value="${st}" ${a.containment_status === st ? "selected" : ""}>${st.toUpperCase()}</option>`).join("")}
                  </select>
                </td>
                <td style="font-size:12px;color:var(--muted);">${escapeHtml(a.notes || "")}</td>
                <td><button class="secondary" type="button" style="padding:2px 7px;font-size:11px;" onclick="deleteCaseAsset(${c.id},${a.id})">×</button></td>
              </tr>`).join("")}
          </tbody>
        </table>`
      : `<div class="status-line">No affected hosts, users, or mailboxes recorded yet. Add one above or click <strong>Auto-Detect from Linked Scans</strong>.</div>`;

    tabBody = `
      <div class="row" style="justify-content:space-between;margin-bottom:10px;">
        <div class="metric-label">Affected Assets &amp; Identities (Blast Radius)</div>
        <button id="autoDetectAssetsBtn" class="secondary" type="button" style="padding:6px 12px;font-size:12px;color:#93c5fd;border-color:rgba(79,140,255,0.45);">✨ Auto-Detect from Linked Scans</button>
      </div>
      <div class="row" style="gap:8px;margin-bottom:14px;flex-wrap:wrap;background:var(--panel-2);padding:10px;border-radius:8px;border:1px solid var(--border);">
        <select id="newAssetType" style="background:var(--panel);color:var(--text);border:1px solid var(--border);border-radius:6px;padding:6px 8px;font-size:12px;">
          <option value="host">Host / Endpoint</option>
          <option value="user">User Account</option>
          <option value="mailbox">Mailbox</option>
          <option value="ip">Internal IP</option>
          <option value="account">Service / Cloud Acct</option>
        </select>
        <input id="newAssetId" type="text" placeholder="e.g. WKSTN-FIN-04 or jane@acme.com" style="flex:1;min-width:180px;padding:6px 9px;font-size:12px;" />
        <select id="newAssetCrit" style="background:var(--panel);color:var(--text);border:1px solid var(--border);border-radius:6px;padding:6px 8px;font-size:12px;">
          <option value="standard">Standard</option>
          <option value="high">High Value</option>
          <option value="crown_jewel">Crown Jewel</option>
        </select>
        <select id="newAssetPriv" style="background:var(--panel);color:var(--text);border:1px solid var(--border);border-radius:6px;padding:6px 8px;font-size:12px;">
          <option value="standard">Standard Priv</option>
          <option value="vip">VIP / Exec</option>
          <option value="admin">Admin / Priv</option>
        </select>
        <input id="newAssetNotes" type="text" placeholder="Notes (optional)" style="width:160px;padding:6px 9px;font-size:12px;" />
        <button id="addAssetBtn" type="button" style="padding:6px 14px;font-size:12px;">+ Add</button>
      </div>
      ${assetRows}`;
  } else if (activeCaseTab === "timeline") {
    const tlRows = timeline.length
      ? `<table>
          <thead><tr><th style="width:22%;">Time (UTC)</th><th style="width:14%;">Phase</th><th style="width:28%;">Event</th><th style="width:31%;">Details</th><th style="width:5%;"></th></tr></thead>
          <tbody>
            ${timeline.map(ev => `
              <tr>
                <td><code style="font-size:11.5px;">${escapeHtml(ev.event_time)}</code></td>
                <td><span class="pill" style="font-size:10.5px;">${escapeHtml(String(ev.phase || "note").toUpperCase())}</span></td>
                <td><strong>${escapeHtml(ev.title)}</strong> <span style="font-size:11px;color:var(--muted);">(${escapeHtml(ev.actor || "analyst")})</span></td>
                <td style="font-size:12px;color:var(--muted);">${escapeHtml(ev.details || "")}</td>
                <td><button class="secondary" type="button" style="padding:2px 7px;font-size:11px;" onclick="deleteCaseTimeline(${c.id},${ev.id})">×</button></td>
              </tr>`).join("")}
          </tbody>
        </table>`
      : `<div class="status-line">No timeline events recorded yet.</div>`;

    tabBody = `
      <div style="background:var(--panel-2);border:1px solid var(--border);border-radius:8px;padding:12px;margin-bottom:14px;">
        <div class="row" style="justify-content:space-between;margin-bottom:8px;">
          <div class="metric-label">Key IR Milestone Timestamps (UTC ISO — powers Dwell Time &amp; MTTC)</div>
          <button id="saveCaseMetricsBtn" type="button" style="padding:5px 12px;font-size:12px;">Save Timestamps</button>
        </div>
        <div class="row" style="gap:10px;flex-wrap:wrap;">
          <div style="flex:1;min-width:160px;">
            <div style="font-size:11px;color:var(--muted);margin-bottom:3px;">Patient Zero / Initial Access</div>
            <input id="tsPatientZero" type="text" value="${escapeHtml(c.patient_zero_at || "")}" placeholder="2026-12-26T14:00:00Z" style="width:100%;padding:6px 8px;font-size:12px;font-family:monospace;" />
          </div>
          <div style="flex:1;min-width:160px;">
            <div style="font-size:11px;color:var(--muted);margin-bottom:3px;">Detected At</div>
            <input id="tsDetected" type="text" value="${escapeHtml(c.detected_at || "")}" placeholder="2026-12-26T15:30:00Z" style="width:100%;padding:6px 8px;font-size:12px;font-family:monospace;" />
          </div>
          <div style="flex:1;min-width:160px;">
            <div style="font-size:11px;color:var(--muted);margin-bottom:3px;">Contained At</div>
            <input id="tsContained" type="text" value="${escapeHtml(c.contained_at || "")}" placeholder="Auto-set on CONTAINED" style="width:100%;padding:6px 8px;font-size:12px;font-family:monospace;" />
          </div>
          <div style="flex:1;min-width:160px;">
            <div style="font-size:11px;color:var(--muted);margin-bottom:3px;">Closed At (Resolution: ${escapeHtml(m.resolution_label || "—")})</div>
            <input id="tsClosed" type="text" value="${escapeHtml(c.closed_at || "")}" placeholder="Auto-set on CLOSED" style="width:100%;padding:6px 8px;font-size:12px;font-family:monospace;" />
          </div>
        </div>
      </div>

      <div class="row" style="gap:8px;margin-bottom:14px;flex-wrap:wrap;background:var(--panel-2);padding:10px;border-radius:8px;border:1px solid var(--border);">
        <select id="newTlPhase" style="background:var(--panel);color:var(--text);border:1px solid var(--border);border-radius:6px;padding:6px 8px;font-size:12px;">
          <option value="initial_access">Initial Access (Patient Zero)</option>
          <option value="detection">Detection</option>
          <option value="containment">Containment</option>
          <option value="eradication">Eradication</option>
          <option value="recovery">Recovery</option>
          <option value="note" selected>Analyst Note</option>
        </select>
        <input id="newTlTime" type="text" placeholder="UTC ISO (blank = now)" style="width:170px;padding:6px 8px;font-size:12px;font-family:monospace;" />
        <input id="newTlTitle" type="text" placeholder="Event title (e.g. User clicked phishing link)" style="flex:1;min-width:180px;padding:6px 9px;font-size:12px;" />
        <input id="newTlDetails" type="text" placeholder="Details / evidence ref" style="flex:1;min-width:150px;padding:6px 9px;font-size:12px;" />
        <button id="addTlBtn" type="button" style="padding:6px 14px;font-size:12px;">+ Log Event</button>
      </div>
      ${tlRows}`;
  } else if (activeCaseTab === "playbook") {
    const phases = [
      ["containment", "1. Containment"],
      ["eradication", "2. Eradication"],
      ["recovery", "3. Recovery"],
      ["lessons_learned", "4. Lessons Learned & Handoff"],
    ];
    const phaseBlocks = phases.map(([key, lbl]) => {
      const ptasks = tasks.filter(t => t.phase === key);
      if (!ptasks.length) return "";
      return `
        <div style="margin-bottom:12px;">
          <div class="metric-label" style="margin-bottom:6px;">${lbl} (${ptasks.filter(t => t.completed).length}/${ptasks.length})</div>
          <div style="display:grid;gap:6px;">
            ${ptasks.map(t => `
              <div class="case-task-row${t.completed ? " done" : ""}">
                <input type="checkbox" ${t.completed ? "checked" : ""} onchange="toggleCaseTask(${c.id},${t.id},this.checked)" style="cursor:pointer;" />
                <span class="task-title" style="flex:1;">${escapeHtml(t.title)}</span>
                ${t.completed_at ? `<span style="font-size:11px;color:#4ade80;font-family:monospace;">✓ ${escapeHtml(t.completed_at)}</span>` : ""}
                <button class="secondary" type="button" style="padding:2px 7px;font-size:11px;" onclick="deleteCaseTask(${c.id},${t.id})">×</button>
              </div>`).join("")}
          </div>
        </div>`;
    }).join("") || `<div class="status-line" style="margin-bottom:14px;">No playbook tasks loaded yet. Pick a NIST template above or add a custom task.</div>`;

    tabBody = `
      <div class="row" style="gap:8px;margin-bottom:12px;flex-wrap:wrap;background:var(--panel-2);padding:10px;border-radius:8px;border:1px solid var(--border);">
        <select id="applyTplSelect" style="background:var(--panel);color:var(--text);border:1px solid var(--border);border-radius:6px;padding:6px 9px;font-size:12px;">
          <option value="phishing_bec">NIST Template: Phishing / BEC</option>
          <option value="malware_endpoint">NIST Template: Malware / Endpoint</option>
          <option value="ransomware_c2">NIST Template: Ransomware / Active C2</option>
          <option value="generic">NIST Template: Generic Incident</option>
        </select>
        <button id="applyTplBtn" class="secondary" type="button" style="padding:6px 12px;font-size:12px;color:#93c5fd;">+ Load Template</button>
        <span style="width:1px;height:20px;background:var(--border);margin:0 4px;"></span>
        <select id="newTaskPhase" style="background:var(--panel);color:var(--text);border:1px solid var(--border);border-radius:6px;padding:6px 8px;font-size:12px;">
          <option value="containment">Containment</option>
          <option value="eradication">Eradication</option>
          <option value="recovery">Recovery</option>
          <option value="lessons_learned">Lessons Learned</option>
        </select>
        <input id="newTaskTitle" type="text" placeholder="Add custom response task..." style="flex:1;min-width:180px;padding:6px 9px;font-size:12px;" />
        <button id="addTaskBtn" type="button" style="padding:6px 14px;font-size:12px;">+ Add Task</button>
      </div>

      ${phaseBlocks}

      <div style="margin-top:16px;padding-top:14px;border-top:1px solid var(--border);">
        <div class="row" style="justify-content:space-between;margin-bottom:8px;">
          <div class="metric-label">Post-Incident Review (PIR) — Included in Case Brief &amp; Evidence Bundle</div>
          <button id="savePirBtn" type="button" style="padding:6px 14px;font-size:12px;">Save PIR</button>
        </div>
        <div style="display:grid;gap:10px;">
          <div>
            <div style="font-size:12px;color:var(--muted);margin-bottom:4px;">Root Cause Analysis</div>
            <textarea id="pirRootCause" rows="3" placeholder="How did the attacker gain initial access and execute?" style="width:100%;background:var(--panel-2);color:var(--text);border:1px solid var(--border);border-radius:8px;padding:8px 10px;font-size:12.5px;">${escapeHtml(c.root_cause || "")}</textarea>
          </div>
          <div>
            <div style="font-size:12px;color:var(--muted);margin-bottom:4px;">Control / Detection Gaps</div>
            <textarea id="pirControlGaps" rows="2" placeholder="What security control missed or delayed detection (e.g. DMARC p=none, missing EDR policy)?" style="width:100%;background:var(--panel-2);color:var(--text);border:1px solid var(--border);border-radius:8px;padding:8px 10px;font-size:12.5px;">${escapeHtml(c.control_gaps || "")}</textarea>
          </div>
          <div>
            <div style="font-size:12px;color:var(--muted);margin-bottom:4px;">Lessons Learned &amp; Hardening Recommendations</div>
            <textarea id="pirLessons" rows="3" placeholder="Concrete remediation actions and long-term hardening steps for the client..." style="width:100%;background:var(--panel-2);color:var(--text);border:1px solid var(--border);border-radius:8px;padding:8px 10px;font-size:12.5px;">${escapeHtml(c.lessons_learned || "")}</textarea>
          </div>
        </div>
      </div>`;
  }

  box.innerHTML = `
    <div class="row" style="justify-content:space-between;margin-bottom:12px;padding-bottom:12px;border-bottom:1px solid var(--border);">
      <div style="flex:1;min-width:220px;">
        <div class="metric-label" style="margin-bottom:4px;">Case #${c.id} • Client: ${escapeHtml(c.client_name || "Default")}${c.lead_analyst ? ` • Lead: ${escapeHtml(c.lead_analyst)}` : ""}</div>
        <input id="editCaseTitle" type="text" value="${escapeHtml(c.title)}" style="font-size:16px;font-weight:700;padding:7px 10px;" />
      </div>
      <div class="row">
        <a class="pill" style="text-decoration:none;color:#86efac;border-color:rgba(34,197,94,0.45);padding:7px 12px;font-size:12px;" href="/api/cases/${c.id}/evidence.zip">⬇ Evidence Bundle (.zip)</a>
        <a class="pill" style="text-decoration:none;color:#93c5fd;padding:7px 12px;font-size:12px;" href="/api/cases/${c.id}/brief" target="_blank" rel="noopener noreferrer">Export Case Brief (HTML) ↗</a>
        <button class="secondary" type="button" style="padding:7px 12px;font-size:12px;color:#fca5a5;border-color:rgba(239,68,68,0.4);" onclick="deleteCase(${c.id})">Delete</button>
      </div>
    </div>

    <div class="ir-kpi-grid">
      <div class="ir-kpi"><div class="metric-label">Dwell Time</div><div class="ir-kpi-val">${escapeHtml(m.dwell_label || "—")}</div></div>
      <div class="ir-kpi"><div class="metric-label">MTTC (Contain)</div><div class="ir-kpi-val">${escapeHtml(m.mttc_label || "—")}</div></div>
      <div class="ir-kpi"><div class="metric-label">Assets Contained</div><div class="ir-kpi-val" style="color:${(m.assets_total > 0 && m.assets_contained === m.assets_total) ? "#4ade80" : "var(--text)"};">${m.assets_contained || 0} / ${m.assets_total || 0}</div></div>
      <div class="ir-kpi"><div class="metric-label">Playbook Progress</div><div class="ir-kpi-val" style="color:${m.playbook_pct === 100 ? "#4ade80" : "#93c5fd"};">${m.playbook_pct || 0}%</div></div>
    </div>

    <div class="case-subtabs">
      <button class="secondary${activeCaseTab === "overview" ? " nav-active" : ""}" type="button" style="padding:6px 12px;font-size:12px;" onclick="switchCaseTab('overview')">Overview &amp; Artifacts (${scans.length}${events.length ? ` • ${events.length} SIEM` : ""})</button>
      <button class="secondary${activeCaseTab === "blast" ? " nav-active" : ""}" type="button" style="padding:6px 12px;font-size:12px;" onclick="switchCaseTab('blast')">Blast Radius (${assets.length})</button>
      <button class="secondary${activeCaseTab === "timeline" ? " nav-active" : ""}" type="button" style="padding:6px 12px;font-size:12px;" onclick="switchCaseTab('timeline')">Timeline &amp; Metrics (${timeline.length})</button>
      <button class="secondary${activeCaseTab === "playbook" ? " nav-active" : ""}" type="button" style="padding:6px 12px;font-size:12px;" onclick="switchCaseTab('playbook')">Playbook &amp; PIR (${m.playbook_pct || 0}%)</button>
    </div>

    <div>${tabBody}</div>
  `;

  if (el("saveCaseDetailBtn")) {
    el("saveCaseDetailBtn").onclick = async () => {
      const r = await fetch(`/api/cases/${c.id}`, {
        method: "POST",
        headers: {"Content-Type": "application/json"},
        body: JSON.stringify({
          title: el("editCaseTitle").value.trim(),
          status: el("editCaseStatus").value,
          severity: el("editCaseSev").value,
          lead_analyst: el("editCaseLead").value.trim(),
          initial_access_vector: el("editCaseVector").value.trim(),
          notes: el("editCaseNotes").value,
        }),
      });
      if (r.ok) {
        const d = await r.json();
        activeCaseData = d.case;
        el("casesMsg").textContent = `✓ Saved Case #${c.id}`;
        loadCasesList();
        renderCaseWorkspace(d.case);
      }
    };
  }
  if (el("addAssetBtn")) {
    el("addAssetBtn").onclick = async () => {
      const ident = el("newAssetId").value.trim();
      if (!ident) return;
      const r = await fetch(`/api/cases/${c.id}/assets`, {
        method: "POST",
        headers: {"Content-Type": "application/json"},
        body: JSON.stringify({
          asset_type: el("newAssetType").value,
          identifier: ident,
          criticality: el("newAssetCrit").value,
          privilege: el("newAssetPriv").value,
          notes: el("newAssetNotes").value.trim(),
        }),
      });
      if (r.ok) {
        const d = await r.json();
        activeCaseData = d.case;
        renderCaseWorkspace(d.case);
      }
    };
  }
  if (el("autoDetectAssetsBtn")) {
    el("autoDetectAssetsBtn").onclick = async () => {
      const r = await fetch(`/api/cases/${c.id}/assets/autodetect`, { method: "POST", headers: {"Content-Type": "application/json"}, body: "{}" });
      if (r.ok) {
        const d = await r.json();
        activeCaseData = d.case;
        el("casesMsg").textContent = d.added ? `✓ Auto-detected ${d.added} new asset(s) from linked scans.` : "No new candidate assets found in linked scans.";
        renderCaseWorkspace(d.case);
      }
    };
  }
  if (el("saveCaseMetricsBtn")) {
    el("saveCaseMetricsBtn").onclick = async () => {
      const r = await fetch(`/api/cases/${c.id}`, {
        method: "POST",
        headers: {"Content-Type": "application/json"},
        body: JSON.stringify({
          patient_zero_at: el("tsPatientZero").value.trim(),
          detected_at: el("tsDetected").value.trim(),
          contained_at: el("tsContained").value.trim(),
          closed_at: el("tsClosed").value.trim(),
        }),
      });
      if (r.ok) {
        const d = await r.json();
        activeCaseData = d.case;
        el("casesMsg").textContent = "✓ Updated IR timestamps & recalculated metrics.";
        renderCaseWorkspace(d.case);
      }
    };
  }
  if (el("addTlBtn")) {
    el("addTlBtn").onclick = async () => {
      const title = el("newTlTitle").value.trim();
      if (!title) return;
      const r = await fetch(`/api/cases/${c.id}/timeline`, {
        method: "POST",
        headers: {"Content-Type": "application/json"},
        body: JSON.stringify({
          phase: el("newTlPhase").value,
          event_time: el("newTlTime").value.trim(),
          title,
          details: el("newTlDetails").value.trim(),
        }),
      });
      if (r.ok) {
        const d = await r.json();
        activeCaseData = d.case;
        renderCaseWorkspace(d.case);
      }
    };
  }
  if (el("applyTplBtn")) {
    el("applyTplBtn").onclick = async () => {
      const btn = el("applyTplBtn");
      const sel = el("applyTplSelect");
      const tpl = sel ? sel.value : "";
      if (!tpl || btn.disabled) return;
      const hasCompleted = (c.tasks || []).some(t => Number(t.completed) === 1);
      if (hasCompleted && !confirm("Replace current playbook (including completed tasks) with this template?")) return;
      const targetCaseId = c.id;
      btn.disabled = true;
      btn.textContent = "Loading…";
      try {
        const r = await fetch(`/api/cases/${targetCaseId}/playbook`, {
          method: "POST",
          headers: {"Content-Type": "application/json"},
          body: JSON.stringify({ template: tpl }),
        });
        const d = await r.json().catch(() => ({}));
        if (!r.ok || !d.case) {
          el("casesMsg").style.color = "#fca5a5";
          el("casesMsg").textContent = `✗ Failed to load template: ${d.error || `HTTP ${r.status}`}`;
          return;
        }
        if (activeCaseId !== targetCaseId) return;
        activeCaseData = d.case;
        el("casesMsg").style.color = "#4ade80";
        el("casesMsg").textContent = `✓ Loaded playbook template (${(d.case.tasks || []).length} tasks).`;
        renderCaseWorkspace(d.case);
        if (el("applyTplSelect")) el("applyTplSelect").value = tpl;
      } catch (err) {
        el("casesMsg").style.color = "#fca5a5";
        el("casesMsg").textContent = `✗ Failed to load template: ${err.message || err}`;
      } finally {
        if (el("applyTplBtn")) {
          el("applyTplBtn").disabled = false;
          el("applyTplBtn").textContent = "+ Load Template";
        }
      }
    };
  }
  if (el("addTaskBtn")) {
    el("addTaskBtn").onclick = async () => {
      const title = el("newTaskTitle").value.trim();
      if (!title) return;
      const r = await fetch(`/api/cases/${c.id}/tasks`, {
        method: "POST",
        headers: {"Content-Type": "application/json"},
        body: JSON.stringify({ phase: el("newTaskPhase").value, title }),
      });
      if (r.ok) {
        const d = await r.json();
        activeCaseData = d.case;
        renderCaseWorkspace(d.case);
      }
    };
  }
  if (el("savePirBtn")) {
    el("savePirBtn").onclick = async () => {
      const r = await fetch(`/api/cases/${c.id}`, {
        method: "POST",
        headers: {"Content-Type": "application/json"},
        body: JSON.stringify({
          root_cause: el("pirRootCause").value,
          control_gaps: el("pirControlGaps").value,
          lessons_learned: el("pirLessons").value,
        }),
      });
      if (r.ok) {
        const d = await r.json();
        activeCaseData = d.case;
        el("casesMsg").textContent = "✓ Saved Post-Incident Review (PIR).";
      }
    };
  }
}

async function updateCaseAssetStatus(caseId, assetId, status) {
  const r = await fetch(`/api/cases/${caseId}/assets/${assetId}`, {
    method: "POST",
    headers: {"Content-Type": "application/json"},
    body: JSON.stringify({ containment_status: status }),
  });
  if (r.ok) {
    const d = await r.json();
    activeCaseData = d.case;
    renderCaseWorkspace(d.case);
  }
}

async function deleteCaseAsset(caseId, assetId) {
  const r = await fetch(`/api/cases/${caseId}/assets/${assetId}`, { method: "DELETE" });
  if (r.ok) {
    const d = await r.json();
    activeCaseData = d.case;
    renderCaseWorkspace(d.case);
  }
}

async function deleteCaseTimeline(caseId, eventId) {
  const r = await fetch(`/api/cases/${caseId}/timeline/${eventId}`, { method: "DELETE" });
  if (r.ok) {
    const d = await r.json();
    activeCaseData = d.case;
    renderCaseWorkspace(d.case);
  }
}

async function toggleCaseTask(caseId, taskId, completed) {
  const r = await fetch(`/api/cases/${caseId}/tasks/${taskId}`, {
    method: "POST",
    headers: {"Content-Type": "application/json"},
    body: JSON.stringify({ completed }),
  });
  if (r.ok) {
    const d = await r.json();
    activeCaseData = d.case;
    renderCaseWorkspace(d.case);
  }
}

async function deleteCaseTask(caseId, taskId) {
  const r = await fetch(`/api/cases/${caseId}/tasks/${taskId}`, { method: "DELETE" });
  if (r.ok) {
    const d = await r.json();
    activeCaseData = d.case;
    renderCaseWorkspace(d.case);
  }
}

async function openRawEventModal(caseId, eventId) {
  const modal = el("rawEventModal");
  if (!modal) return;
  const ev = (activeCaseData && Array.isArray(activeCaseData.events))
    ? activeCaseData.events.find(e => Number(e.id) === Number(eventId))
    : null;
  if (el("rawEventModalTitle")) {
    el("rawEventModalTitle").textContent = ev
      ? `Raw Alert Evidence — Rule ${ev.rule_id || "?"} (${ev.agent_name || "unknown"})`
      : `Raw Alert Evidence #${eventId}`;
  }
  if (el("rawEventModalSub")) {
    el("rawEventModalSub").textContent = ev
      ? `Occurrences: ${ev.occurrences || 1} • Last seen: ${ev.last_seen || "—"} • Fingerprint: ${String(ev.fingerprint || "").slice(0, 16)}…`
      : "Original unmodified JSON preserved as case evidence.";
  }
  if (el("downloadRawEventLink")) {
    el("downloadRawEventLink").href = `/api/cases/${caseId}/events/${eventId}/raw?download=1`;
  }
  let pretty = "";
  try {
    const r = await fetch(`/api/cases/${caseId}/events/${eventId}/raw`);
    pretty = r.ok ? await r.text() : JSON.stringify({ error: `HTTP ${r.status}` }, null, 2);
  } catch (err) {
    pretty = ev && ev.raw_json ? ev.raw_json : String(err);
  }
  el("rawEventModalBody").textContent = pretty;
  modal.classList.remove("hidden");
  modal.style.display = "flex";
}

function closeRawEventModal() {
  const modal = el("rawEventModal");
  if (!modal) return;
  modal.classList.add("hidden");
  modal.style.display = "none";
}

if (el("closeRawEventBtn")) el("closeRawEventBtn").onclick = closeRawEventModal;
if (el("rawEventModal")) {
  el("rawEventModal").onclick = e => { if (e.target === el("rawEventModal")) closeRawEventModal(); };
}
if (el("copyRawEventBtn")) {
  el("copyRawEventBtn").onclick = () => {
    const txt = el("rawEventModalBody") ? el("rawEventModalBody").textContent : "";
    if (navigator.clipboard && txt) navigator.clipboard.writeText(txt);
    el("copyRawEventBtn").textContent = "✓ Copied";
    setTimeout(() => { if (el("copyRawEventBtn")) el("copyRawEventBtn").textContent = "Copy JSON"; }, 1400);
  };
}

async function deleteCaseEvent(caseId, eventId) {
  const r = await fetch(`/api/cases/${caseId}/events/${eventId}`, { method: "DELETE" });
  if (r.ok) {
    const d = await r.json();
    activeCaseData = d.case;
    renderCaseWorkspace(d.case);
  }
}

async function removeScanFromCase(caseId, hid) {
  await fetch(`/api/cases/${caseId}/scans/${hid}`, { method: "DELETE" });
  openCaseDetail(caseId, true);
}

async function deleteCase(caseId) {
  if (!confirm(`Delete Case #${caseId}? (Scan history is kept.)`)) return;
  await fetch(`/api/cases/${caseId}`, { method: "DELETE" });
  if (activeCaseId === caseId) {
    activeCaseId = null;
    el("caseDetailBox").classList.add("hidden");
    if (el("caseEmptyState")) el("caseEmptyState").classList.remove("hidden");
  }
  loadCasesList();
}

function startNewTriage() {
  showPage("triage");
  clearError();
  el("inputCard").classList.remove("hidden");
  el("newScanBar").classList.add("hidden");
  el("resultArea").classList.add("hidden");
  el("batchCard").classList.add("hidden");
  if (el("feedbackMsg")) el("feedbackMsg").textContent = "";
  setDetonateBanner(null);
  if (el("indicatorInput")) el("indicatorInput").value = "";
  if (el("rawTextInput")) el("rawTextInput").value = "";
  if (el("fileInput")) el("fileInput").value = "";
}

el("openCasesBtn").onclick = () => showPage("cases");
el("openTriageBtn").onclick = () => showPage("triage");
el("brandHomeBtn").onclick = startNewTriage;
el("backToTriageBtn").onclick = () => showPage("triage");
el("caseStatusFilter").onchange = loadCasesList;

el("createCaseBtn").onclick = async () => {
  const title = el("caseTitleInput").value.trim();
  if (!title) return;
  const cid = el("activeClientSelect").value;
  const body = {
    title,
    severity: el("caseSevSelect").value,
    template: el("caseTemplateSelect") ? el("caseTemplateSelect").value : "",
  };
  if (cid) body.client_id = Number(cid);
  const res = await fetch("/api/cases", { method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify(body) });
  if (res.ok) {
    const d = await res.json();
    el("caseTitleInput").value = "";
    el("casesMsg").textContent = `✓ Created Case #${d.case.id}`;
    openCaseDetail(d.case.id);
  }
};

el("addToCaseBtn").onclick = async () => {
  if (!lastHistoryId) return showError("Scan an artifact first before adding to a case.");
  const res = await fetch("/api/cases");
  const { cases = [] } = await res.json();
  const promptText = cases.length
    ? "Enter Case ID to add to (or type a NEW case title):\n" + cases.slice(0, 8).map(c => `  #${c.id} — ${c.title} (${c.status})`).join("\n")
    : "No cases yet — enter a title for a new Incident Case:";
  const ans = prompt(promptText, cases.length ? String(cases[0].id) : `Incident: ${(lastRoot && lastRoot.display_name) || "Artifact"}`);
  if (!ans || !ans.trim()) return;
  const clean = ans.trim().replace(/^#/, "");
  if (/^\d+$/.test(clean) && cases.some(c => String(c.id) === clean)) {
    await fetch(`/api/cases/${clean}/scans`, { method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify({ history_id: lastHistoryId }) });
    el("feedbackMsg").style.color = "#4ade80";
    el("feedbackMsg").textContent = `✓ Added to Incident Case #${clean}`;
  } else {
    const cid = el("activeClientSelect").value;
    const body = { title: ans.trim(), severity: lastRoot && lastRoot.risk_score >= 7 ? "HIGH" : "MEDIUM", history_ids: [lastHistoryId] };
    if (cid) body.client_id = Number(cid);
    const cr = await fetch("/api/cases", { method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify(body) });
    if (cr.ok) {
      const d = await cr.json();
      el("feedbackMsg").style.color = "#4ade80";
      el("feedbackMsg").textContent = `✓ Created Case #${d.case.id} with this scan`;
    }
  }
};

el("createCaseFromCorrBtn").onclick = async () => {
  const hids = [...new Set([lastHistoryId, ...lastCorrelations.map(c => c.history_id)].filter(Boolean))];
  if (!hids.length) return;
  const title = prompt("Incident Case title for this campaign:", `Campaign: ${(lastRoot && lastRoot.display_name) || "Correlated Scans"}`);
  if (!title || !title.trim()) return;
  const cid = el("activeClientSelect").value;
  const body = { title: title.trim(), severity: "HIGH", history_ids: hids };
  if (cid) body.client_id = Number(cid);
  const res = await fetch("/api/cases", { method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify(body) });
  if (res.ok) {
    const d = await res.json();
    el("feedbackMsg").style.color = "#4ade80";
    el("feedbackMsg").textContent = `✓ Created Campaign Case #${d.case.id} (${hids.length} linked scans)`;
  }
};

// ---- Self-Tuning Scoring Calibration Modal ----
const calModal = el("calibrationModal");

async function loadCalibration() {
  const res = await fetch("/api/calibration");
  const d = await res.json();
  el("calSummary").innerHTML = `
    <span class="pill">Labeled: ${d.total_labeled}</span>
    <span class="pill" style="color:#fca5a5;">TP: ${d.true_positives} (med ${d.tp_median_risk ?? "n/a"})</span>
    <span class="pill" style="color:#86efac;">FP: ${d.false_positives} (med ${d.fp_median_risk ?? "n/a"})</span>
    <span class="pill" style="color:#93c5fd;">Precision: ${d.precision !== null ? Math.round(d.precision * 100) + "%" : "n/a"}</span>
  `;
  const suggs = d.suggestions || [];
  el("calBody").innerHTML = suggs.length
    ? suggs.map(s => `
      <tr>
        <td><code>${escapeHtml(s.source)}</code></td>
        <td>${s.tp}</td>
        <td>${s.fp}</td>
        <td>${Math.round(s.precision * 100)}%</td>
        <td>${s.current_reliability.toFixed(2)} → <strong style="color:${s.actionable ? "#93c5fd" : "var(--muted)"};">${s.suggested_reliability.toFixed(2)}</strong> (${s.delta >= 0 ? "+" : ""}${s.delta.toFixed(2)})</td>
      </tr>`).join("")
    : `<tr><td colspan="5" style="color:var(--muted);">Label at least 2 scans as True Positive or False Positive to generate per-source calibration suggestions.</td></tr>`;
}

el("openCalibrationBtn").onclick = () => {
  el("calMsg").textContent = "";
  calModal.classList.remove("hidden");
  calModal.style.display = "flex";
  loadCalibration();
};
el("closeCalibrationBtn").onclick = () => { calModal.classList.add("hidden"); calModal.style.display = "none"; };
calModal.addEventListener("click", e => { if (e.target === calModal) { calModal.classList.add("hidden"); calModal.style.display = "none"; } });

el("applyCalBtn").onclick = async () => {
  const res = await fetch("/api/calibration/apply", { method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify({}) });
  if (res.ok) {
    el("calMsg").textContent = "✓ Applied suggested reliability weights!";
    loadCalibration();
  }
};
el("resetCalBtn").onclick = async () => {
  const res = await fetch("/api/calibration/reset", { method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify({}) });
  if (res.ok) {
    el("calMsg").textContent = "✓ Reset scoring weights to defaults.";
    loadCalibration();
  }
};

// Respond & Hunt copy/download buttons
el("copyClientEmailBtn").onclick = () => lastResponseKit && copyWithFeedback("copyClientEmailBtn", lastResponseKit.client_email);
el("copyKqlBtn").onclick = () => lastResponseKit && copyWithFeedback("copyKqlBtn", lastResponseKit.kql);
el("copySplunkBtn").onclick = () => lastResponseKit && copyWithFeedback("copySplunkBtn", lastResponseKit.splunk);
if (el("copyWazuhDqlBtn")) el("copyWazuhDqlBtn").onclick = () => lastResponseKit && copyWithFeedback("copyWazuhDqlBtn", lastResponseKit.wazuh_dql);
el("copyM365Btn").onclick = () => lastResponseKit && copyWithFeedback("copyM365Btn", lastResponseKit.m365_purge);
el("copyYaraBtn").onclick = () => lastResponseKit && copyWithFeedback("copyYaraBtn", lastResponseKit.yara);
el("dlYaraBtn").onclick = () => lastResponseKit && download(lastResponseKit.yara_filename || "rule.yar", lastResponseKit.yara, "text/plain");
el("copySigmaBtn").onclick = () => lastResponseKit && copyWithFeedback("copySigmaBtn", lastResponseKit.sigma);
el("dlSigmaBtn").onclick = () => lastResponseKit && download(lastResponseKit.sigma_filename || "rule.sigma.yml", lastResponseKit.sigma, "text/yaml");
if (el("copyWazuhRuleBtn")) el("copyWazuhRuleBtn").onclick = () => lastResponseKit && copyWithFeedback("copyWazuhRuleBtn", lastResponseKit.wazuh_rule_xml);
if (el("dlWazuhRuleBtn")) el("dlWazuhRuleBtn").onclick = () => lastResponseKit && download(lastResponseKit.wazuh_rule_filename || "local_rules.xml", lastResponseKit.wazuh_rule_xml, "application/xml");
el("copyBlocklistBtn").onclick = () => lastResponseKit && copyWithFeedback("copyBlocklistBtn", lastResponseKit.blocklist);
el("dlBlocklistBtn").onclick = () => lastResponseKit && download(`${(lastRoot && lastRoot.display_name) || "artifact"}.blocklist.txt`, lastResponseKit.blocklist, "text/plain");

// Expand/collapse New Scan bar
el("expandInputBtn").onclick = () => {
  el("inputCard").classList.toggle("hidden");
};

// Export / More dropdown menu
el("exportMenuBtn").onclick = e => {
  e.stopPropagation();
  el("exportMenuPop").classList.toggle("hidden");
};
document.addEventListener("click", () => {
  if (el("exportMenuPop")) el("exportMenuPop").classList.add("hidden");
});
el("exportMenuPop").addEventListener("click", () => el("exportMenuPop").classList.add("hidden"));

// Global drag-and-drop so analyst can drop a file even when inputCard is collapsed
let dragDepth = 0;
window.addEventListener("dragenter", e => {
  if (e.dataTransfer && Array.from(e.dataTransfer.types || []).includes("Files")) {
    dragDepth++;
    document.body.classList.add("page-drag");
  }
});
window.addEventListener("dragover", e => { e.preventDefault(); });
window.addEventListener("dragleave", () => {
  dragDepth = Math.max(0, dragDepth - 1);
  if (dragDepth === 0) document.body.classList.remove("page-drag");
});
window.addEventListener("drop", e => {
  e.preventDefault();
  dragDepth = 0;
  document.body.classList.remove("page-drag");
  if (e.target && e.target.closest && e.target.closest("#dropzone")) return;
  if (e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files.length) {
    scanFiles(e.dataTransfer.files);
  }
});
el("exportHtmlBtn").onclick = () => lastRoot && lastHtml && download(`${lastRoot.display_name}.triage.html`, lastHtml, "text/html");
el("indicatorInput").addEventListener("keydown", e => { if (e.key === "Enter") scanIndicator(); });
el("exportJsonBtn").onclick = () => lastRoot && download(`${lastRoot.display_name}.triage.json`, JSON.stringify(lastRoot, null, 2), "application/json");
el("exportMdBtn").onclick = () => lastRoot && download(`${lastRoot.display_name}.triage.md`, lastMarkdown, "text/markdown");
el("exportEvidenceBtn").onclick = () => {
  if (!lastHistoryId) return showError("Save or run a scan first to download its Evidence Bundle.");
  window.location.href = `/api/history/${lastHistoryId}/evidence.zip`;
};

const modal = el("settingsModal");
modal.style.display = "none";

function updateAiProviderFields(setDefaultModel) {
  const p = el("cfgLlmProvider").value;
  const saved = el("keyLlm").dataset.saved === "1";
  const keyRow = el("llmKeyRow");
  const urlRow = el("llmUrlRow");
  const lbl = el("llmKeyLabel");
  const inp = el("keyLlm");
  const mdl = el("cfgLlmModel");
  const keyLink = el("llmKeyLink");
  if (p === "gemini") {
    keyRow.style.display = "";
    urlRow.style.display = "none";
    lbl.textContent = "Google Gemini API Key (AI Studio)";
    if (keyLink) { keyLink.href = "https://aistudio.google.com/apikey"; keyLink.textContent = "Get Gemini key ↗"; }
    inp.placeholder = saved ? "•••••••• (saved — leave blank to keep)" : "Paste AIza... key here";
    if (setDefaultModel && (!mdl.value || mdl.value === "llama3.2")) mdl.value = "gemini-2.5-flash";
    mdl.placeholder = "gemini-2.5-flash";
  } else if (p === "anthropic") {
    keyRow.style.display = "";
    urlRow.style.display = "none";
    lbl.textContent = "Anthropic Claude API Key";
    if (keyLink) { keyLink.href = "https://console.anthropic.com/settings/keys"; keyLink.textContent = "Get Claude key ↗"; }
    inp.placeholder = saved ? "•••••••• (saved — leave blank to keep)" : "Paste sk-ant-... key here";
    if (setDefaultModel && (!mdl.value || mdl.value === "llama3.2")) mdl.value = "claude-3-5-haiku-latest";
    mdl.placeholder = "claude-3-5-haiku-latest";
  } else if (p === "openai") {
    keyRow.style.display = "";
    urlRow.style.display = "";
    lbl.textContent = "OpenAI / Groq / OpenRouter API Key";
    if (keyLink) { keyLink.href = "https://platform.openai.com/api-keys"; keyLink.textContent = "Get OpenAI key ↗"; }
    inp.placeholder = saved ? "•••••••• (saved — leave blank to keep)" : "Paste sk-... key here";
    if (setDefaultModel && (!mdl.value || mdl.value === "llama3.2")) mdl.value = "gpt-4o-mini";
    mdl.placeholder = "gpt-4o-mini";
  } else if (p === "ollama") {
    keyRow.style.display = "none";
    urlRow.style.display = "";
    if (setDefaultModel && (!mdl.value || mdl.value.startsWith("gemini") || mdl.value.startsWith("claude"))) mdl.value = "llama3.2";
    mdl.placeholder = "llama3.2";
  } else {
    keyRow.style.display = "";
    urlRow.style.display = "";
    lbl.textContent = "AI API Key (Gemini / OpenAI / Anthropic)";
    if (keyLink) { keyLink.href = "https://aistudio.google.com/apikey"; keyLink.textContent = "Get free Gemini key ↗"; }
    inp.placeholder = saved ? "•••••••• (saved — leave blank to keep)" : "Paste your AI API key here";
  }
}

el("cfgLlmProvider").addEventListener("change", () => updateAiProviderFields(true));
el("openSettingsBtn").onclick = () => { el("settingsMsg").textContent = ""; updateAiProviderFields(false); modal.classList.remove("hidden"); modal.style.display = "flex"; };
el("closeSettingsBtn").onclick = () => { modal.classList.add("hidden"); modal.style.display = "none"; };
modal.addEventListener("click", e => { if (e.target === modal) { modal.classList.add("hidden"); modal.style.display = "none"; } });

async function clearKey(fieldName, inputId) {
  const res = await fetch("/api/settings", {
    method: "POST",
    headers: {"Content-Type": "application/json"},
    body: JSON.stringify({ [fieldName]: "" }),
  });
  if (res.ok) {
    el(inputId).value = "";
    el("settingsMsg").textContent = "Key removed.";
    loadStatus();
  }
}

el("testAiBtn").onclick = async () => {
  el("testAiBtn").disabled = true;
  el("settingsMsg").style.color = "var(--muted)";
  el("settingsMsg").textContent = "Testing AI connection...";
  const payload = {
    llm_provider: el("cfgLlmProvider").value,
    llm_base_url: el("cfgLlmUrl").value.trim(),
    llm_model: el("cfgLlmModel").value.trim(),
  };
  if (el("keyLlm").value.trim()) payload.llm_api_key = el("keyLlm").value.trim();
  try {
    const res = await fetch("/api/test-ai", {
      method: "POST",
      headers: {"Content-Type": "application/json"},
      body: JSON.stringify(payload),
    });
    const data = await res.json();
    if (res.ok && data.ok) {
      el("settingsMsg").style.color = "#4ade80";
      el("settingsMsg").textContent = `✓ Working! ${data.provider} (${data.model}) in ${data.elapsed_seconds}s`;
    } else {
      el("settingsMsg").style.color = "#f87171";
      el("settingsMsg").textContent = `✗ Failed (${data.provider}): ${data.error || "Unknown error"}`;
    }
  } catch (e) {
    el("settingsMsg").style.color = "#f87171";
    el("settingsMsg").textContent = `✗ Request failed: ${e.message}`;
  } finally {
    el("testAiBtn").disabled = false;
  }
};

el("saveSettingsBtn").onclick = async () => {
  const payload = {
    llm_provider: el("cfgLlmProvider").value,
    llm_base_url: el("cfgLlmUrl").value.trim(),
    llm_model: el("cfgLlmModel").value.trim(),
  };
  if (el("keyVt").value.trim()) payload.vt_api_key = el("keyVt").value.trim();
  if (el("keyAbuseCh").value.trim()) payload.abusech_auth_key = el("keyAbuseCh").value.trim();
  if (el("keyAbuseIp").value.trim()) payload.abuseipdb_api_key = el("keyAbuseIp").value.trim();
  if (el("keyOtx").value.trim()) payload.otx_api_key = el("keyOtx").value.trim();
  if (el("keyUrlscan").value.trim()) payload.urlscan_api_key = el("keyUrlscan").value.trim();
  if (el("keyHybrid").value.trim()) payload.hybrid_analysis_api_key = el("keyHybrid").value.trim();
  if (el("keyTriage").value.trim()) payload.triage_api_key = el("keyTriage").value.trim();
  if (el("cfgMispUrl").value.trim()) payload.misp_url = el("cfgMispUrl").value.trim();
  if (el("keyMisp").value.trim()) payload.misp_api_key = el("keyMisp").value.trim();
  if (el("cfgQemuWin") && el("cfgQemuWin").value.trim()) payload.qemu_windows_image = el("cfgQemuWin").value.trim();
  if (el("cfgQemuLin") && el("cfgQemuLin").value.trim()) payload.qemu_linux_image = el("cfgQemuLin").value.trim();
  if (el("keyWebhook").value.trim()) payload.webhook_url = el("keyWebhook").value.trim();
  if (el("keyLlm").value.trim()) payload.llm_api_key = el("keyLlm").value.trim();

  const res = await fetch("/api/settings", {
    method: "POST",
    headers: {"Content-Type": "application/json"},
    body: JSON.stringify(payload),
  });
  const data = await res.json();
  if (!res.ok) {
    el("settingsMsg").style.color = "#f87171";
    el("settingsMsg").textContent = data.error || "Failed to save";
    return;
  }
  el("keyVt").value = "";
  el("keyAbuseCh").value = "";
  el("keyAbuseIp").value = "";
  el("keyOtx").value = "";
  el("keyUrlscan").value = "";
  el("keyHybrid").value = "";
  el("keyTriage").value = "";
  el("keyMisp").value = "";
  el("keyWebhook").value = "";
  el("keyLlm").value = "";
  el("settingsMsg").style.color = "#4ade80";
  el("settingsMsg").textContent = "Saved! Active immediately.";
  loadStatus();
};

const dz = el("dropzone");
const fi = el("fileInput");
dz.onclick = () => fi.click();
fi.onchange = () => fi.files.length && scanFiles(fi.files);
dz.addEventListener("dragover", e => { e.preventDefault(); dz.classList.add("drag"); });
dz.addEventListener("dragleave", () => dz.classList.remove("drag"));
dz.addEventListener("drop", e => {
  e.preventDefault();
  dz.classList.remove("drag");
  if (e.dataTransfer.files.length) scanFiles(e.dataTransfer.files);
});

async function loadClients() {
  try {
    const res = await fetch("/api/clients");
    const data = await res.json();
    const clients = data.clients || [];
    const sel = el("activeClientSelect");
    const cur = sel.value;
    sel.innerHTML = `<option value="">Client: Default</option>` + clients.map(c => `<option value="${c.id}">Client: ${escapeHtml(c.name)}${c.strict_offline ? " (offline)" : ""}</option>`).join("");
    sel.value = cur;
    el("clientsList").innerHTML = clients.length
      ? clients.map(c => `<div class="tree-node" style="cursor:default;"><div><strong>${escapeHtml(c.name)}</strong> ${c.strict_offline ? `<span class="pill">strict offline</span>` : ""}<div style="color:var(--muted);font-size:12px;">Domains: ${escapeHtml((c.domains||[]).join(", ") || "—")} • VIPs: ${escapeHtml((c.vip_names||[]).join(", ") || "—")}</div></div><div class="row"><a class="pill" style="text-decoration:none;color:#93c5fd;" href="/api/clients/${c.id}/summary" target="_blank">Summary</a><button class="secondary" style="padding:4px 10px;font-size:12px;" onclick="deleteClient(${c.id})">Delete</button></div></div>`).join("")
      : `<div class="status-line">No client workspaces saved yet.</div>`;
  } catch (e) {}
}

async function deleteClient(id) {
  await fetch(`/api/clients/${id}`, { method: "DELETE" });
  loadClients();
}

el("openClientsBtn").onclick = () => showPage("clients");
el("saveClientBtn").onclick = async () => {
  const name = el("clName").value.trim();
  if (!name) return;
  const res = await fetch("/api/clients", {
    method: "POST",
    headers: {"Content-Type": "application/json"},
    body: JSON.stringify({
      name,
      domains: el("clDomains").value,
      vip_names: el("clVips").value,
      allowlist: el("clAllowlist").value,
      strict_offline: el("clStrictOffline").checked,
    }),
  });
  if (res.ok) {
    el("clName").value = ""; el("clDomains").value = ""; el("clVips").value = ""; el("clAllowlist").value = ""; el("clStrictOffline").checked = false;
    el("clientsMsg").textContent = "Client saved!";
    loadClients();
  }
};

const pModal = el("pluginsModal");
function openPluginsModal() {
  const list = el("pluginsList");
  list.innerHTML = (lastPlugins || []).map(p => `
    <div class="tree-node" style="cursor:default;align-items:flex-start;">
      <div>
        <strong>${escapeHtml(p.name)}</strong>
        <span style="color:var(--muted);font-size:12px;">(${escapeHtml((p.artifact_types || []).join(", "))}${p.requires_online ? " • online" : ""})</span>
        <div style="color:var(--muted);font-size:12px;margin-top:2px;">${escapeHtml(p.description || "")}</div>
        ${!p.available && p.install_hint ? `<div style="color:#fbbf24;font-size:12px;margin-top:3px;">Install: <code>${escapeHtml(p.install_hint)}</code></div>` : ""}
      </div>
      <span class="pill" style="color:${p.available ? "#4ade80" : "#f87171"};border-color:${p.available ? "rgba(34,197,94,0.4)" : "rgba(239,68,68,0.4)"};">
        ${p.available ? "✓ Installed" : "✗ Missing"}
      </span>
    </div>
  `).join("") || `<div class="status-line">No plugins reported.</div>`;
  pModal.classList.remove("hidden");
  pModal.style.display = "flex";
}
el("closePluginsBtn").onclick = () => { pModal.classList.add("hidden"); pModal.style.display = "none"; };
pModal.addEventListener("click", e => { if (e.target === pModal) { pModal.classList.add("hidden"); pModal.style.display = "none"; } });
if (el("openPluginsBtn")) el("openPluginsBtn").onclick = openPluginsModal;

// Collapsible left sidebar
(function initSidebar() {
  const sb = el("sidebar");
  const btn = el("sidebarToggleBtn");
  if (!sb || !btn) return;
  const setCollapsed = collapsed => {
    sb.classList.toggle("collapsed", collapsed);
    btn.textContent = collapsed ? "»" : "«";
    try { localStorage.setItem("triagetool_sidebar_collapsed", collapsed ? "1" : "0"); } catch (e) {}
  };
  try {
    if (localStorage.getItem("triagetool_sidebar_collapsed") === "1") setCollapsed(true);
  } catch (e) {}
  btn.onclick = () => setCollapsed(!sb.classList.contains("collapsed"));
})();

loadStatus();
loadClients();
