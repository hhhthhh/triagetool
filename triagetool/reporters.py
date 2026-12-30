"""Output formatters: Terminal text, Markdown report, and JSON."""

from __future__ import annotations

import html
import json
from typing import Dict, List

from .enrichment import collect_iocs, defang, map_mitre_techniques
from .models.signals import TriageResult


def to_json(result: TriageResult, indent: int = 2) -> str:
    return json.dumps(result.to_dict(), indent=indent)


def to_terminal(result: TriageResult) -> str:
    lines: List[str] = []
    _append_terminal_node(lines, result, indent=0)
    return "\n".join(lines)


def _append_terminal_node(lines: List[str], res: TriageResult, indent: int) -> None:
    pad = "  " * indent
    prefix = "└─ " if indent > 0 else ""
    lines.append(
        f"{pad}{prefix}[{res.verdict}] {res.display_name} ({res.artifact_type})"
    )
    lines.append(
        f"{pad}   Risk: {res.risk_score:.2f}/10.0  |  Confidence: {res.confidence*100:.0f}% ({res.confidence_label})  |  Action: {res.recommended_action}"
    )
    if res.driven_by_display_name:
        lines.append(
            f"{pad}   Driven by child: {res.driven_by_display_name} ({res.driven_by_artifact_id[:28]}...)  [own risk: {res.own_risk_score:.2f}]"
        )
    if res.guardrails_triggered:
        lines.append(f"{pad}   Guardrails: {', '.join(res.guardrails_triggered)}")
    if res.metadata.get("offline_warning"):
        lines.append(f"{pad}   [!] {res.metadata['offline_warning']}")
    if res.metadata.get("ti_key_warning"):
        lines.append(f"{pad}   [!] {res.metadata['ti_key_warning']}")
    ai = res.metadata.get("ai_analysis")
    if isinstance(ai, dict) and ai.get("reason"):
        lines.append(f"{pad}   AI ({ai.get('provider')}/{ai.get('model')}): {ai.get('title')} [{ai.get('direction')}, sev={ai.get('severity')}]")
        lines.append(f"{pad}     {ai.get('reason')}")
        for step in ai.get("recommended_next_steps") or []:
            lines.append(f"{pad}     → {step}")
    if res.top_contributors:
        lines.append(f"{pad}   Top signals:")
        for c in res.top_contributors[:5]:
            sign = "+" if c["direction"] == "malicious" else "-"
            lines.append(f"{pad}     {sign} {c['title']} ({c['source']}, impact={c['impact']})")
    if res.analyzers_failed:
        failed_str = ", ".join(f"{k}: {v}" for k, v in res.analyzers_failed.items())
        lines.append(f"{pad}   Analyzer errors: {failed_str}")
    for child in res.children:
        _append_terminal_node(lines, child, indent=indent + 1)


def to_markdown(result: TriageResult | dict) -> str:
    rd = result.to_dict() if isinstance(result, TriageResult) else result
    meta = rd.get("metadata") or {}
    cb = rd.get("confidence_breakdown") or {}
    guardrails = rd.get("guardrails_triggered") or []
    signals = rd.get("signals") or []
    children = rd.get("children") or []
    lines: List[str] = [
        f"# Triage Report: `{rd.get('display_name', '')}`",
        "",
        "| Field | Value |",
        "| :--- | :--- |",
        f"| **Artifact ID** | `{rd.get('artifact_id', '')}` |",
        f"| **Type** | `{rd.get('artifact_type', '')}` |",
        f"| **Risk Score** | **{float(rd.get('risk_score', 0)):.2f} / 10.0** |",
        f"| **Verdict** | `{rd.get('verdict', '')}` |",
        f"| **Confidence** | **{float(rd.get('confidence', 0))*100:.0f}%** (`{rd.get('confidence_label', '')}`) |",
        f"| **Recommended Action** | `{rd.get('recommended_action', '')}` |",
    ]
    if rd.get("driven_by_display_name"):
        lines.append(f"| **Driven By** | `{rd['driven_by_display_name']}` (`{rd.get('driven_by_artifact_id', '')}`) |")
    if guardrails:
        lines.append(f"| **Guardrails** | {', '.join(f'`{g}`' for g in guardrails)} |")
    if meta.get("offline_warning"):
        lines.extend(["", f"> **Warning:** {meta['offline_warning']}"])
    if meta.get("ti_key_warning"):
        lines.extend(["", f"> **Warning:** {meta['ti_key_warning']}"])
    ai = meta.get("ai_analysis")
    if isinstance(ai, dict) and ai.get("reason"):
        lines.extend([
            "",
            f"## AI Evidence Assessment (`{ai.get('provider')}` / `{ai.get('model')}`)",
            f"**{ai.get('title')}** — direction: `{ai.get('direction')}`, severity: `{ai.get('severity')}`",
            "",
            ai.get("reason", ""),
        ])
        if ai.get("key_findings"):
            lines.extend(["", "**Key Findings:**"])
            for kf in ai["key_findings"]:
                lines.append(f"- {kf}")
        if ai.get("false_positive_notes"):
            lines.extend(["", f"**False-Positive Notes:** {ai['false_positive_notes']}"])
        if ai.get("recommended_next_steps"):
            lines.extend(["", "**Recommended Next Steps:**"])
            for ns in ai["recommended_next_steps"]:
                lines.append(f"- {ns}")

    lines.extend([
        "",
        "## Confidence Breakdown",
        f"- **Coverage:** {float(cb.get('coverage', 0))*100:.0f}% ({len(rd.get('analyzers_succeeded') or [])}/{len(rd.get('analyzers_attempted') or [])} analyzers succeeded)",
        f"- **Agreement:** {float(cb.get('agreement', 0))*100:.0f}%",
        f"- **Mean Source Reliability:** {float(cb.get('mean_reliability', 0))*100:.0f}%",
        "",
        "## Signals",
    ])
    if not signals:
        lines.append("_No signals collected (insufficient evidence)._")
    else:
        lines.append("| Direction | Severity | Source | Title | Ref |")
        lines.append("| :--- | :---: | :--- | :--- | :--- |")
        for s in signals:
            lines.append(f"| `{s.get('direction', '')}` | `{float(s.get('severity', 0)):.2f}` | `{s.get('source', '')}` | {s.get('title', '')} | `{s.get('evidence_ref', '')}` |")

    if children:
        lines.extend(["", "## Nested Artifacts"])
        for c in children:
            _append_md_child_dict(lines, c, level=0)

    return "\n".join(lines) + "\n"


def _append_md_child_dict(lines: List[str], rd: dict, level: int) -> None:
    pad = "  " * level
    lines.append(
        f"{pad}- **`{rd.get('display_name', '')}`** (`{rd.get('artifact_type', '')}`, relation=`{rd.get('relation', '')}`) — "
        f"Risk **{float(rd.get('risk_score', 0)):.2f}** `{rd.get('verdict', '')}`, Confidence **{float(rd.get('confidence', 0))*100:.0f}%**"
    )
    for c in rd.get("children") or []:
        _append_md_child_dict(lines, c, level + 1)


def _render_html_children(children: List[dict], depth: int = 0) -> str:
    esc = html.escape
    parts: List[str] = []
    for c in children:
        indent = depth * 18
        sigs = [s for s in (c.get("signals") or []) if s.get("direction") == "malicious"][:4]
        sig_note = "; ".join(esc(str(s.get("title", ""))) for s in sigs)
        parts.append(
            f"<div style='margin:6px 0 6px {indent}px;padding:8px 10px;border:1px solid #e2e8f0;border-radius:8px;background:#f8fafc;'>"
            f"<strong>{esc(str(c.get('display_name','')))}</strong> "
            f"<span class='muted'>({esc(str(c.get('artifact_type','')))}, {esc(str(c.get('relation','')))})</span> — "
            f"<strong>{float(c.get('risk_score',0)):.2f} {esc(str(c.get('verdict','')))}</strong>"
            + (f"<div class='muted' style='margin-top:3px;'>Key findings: {sig_note}</div>" if sig_note else "")
            + "</div>"
        )
        if c.get("children"):
            parts.append(_render_html_children(c["children"], depth + 1))
    return "".join(parts)


def to_html(result: TriageResult | dict) -> str:
    """Render a standalone, printable HTML case report with embedded CSS (accepts TriageResult or dict)."""
    rd = result.to_dict() if isinstance(result, TriageResult) else result
    iocs = collect_iocs(rd)
    mitre = map_mitre_techniques(rd)
    esc = html.escape

    risk = float(rd.get("risk_score", 0.0))
    conf = float(rd.get("confidence", 0.0))
    color = (
        "#ef4444" if risk >= 9 else
        "#f97316" if risk >= 7 else
        "#f59e0b" if risk >= 4 else
        "#84cc16" if risk >= 2 else
        "#22c55e"
    )

    sig_rows = "".join(
        f"<tr><td class='dir-{esc(str(s.get('direction','')))}'>{esc(str(s.get('direction','')))}</td>"
        f"<td>{float(s.get('severity',0)):.2f}</td><td><code>{esc(str(s.get('source','')))}</code></td>"
        f"<td><strong>{esc(str(s.get('title','')))}</strong><div class='muted'>{esc(str(s.get('description','')))}</div></td>"
        f"<td><code>{esc(str(s.get('evidence_ref','')))}</code></td></tr>"
        for s in (rd.get("signals") or [])
    ) or "<tr><td colspan='5' class='muted'>No signals collected.</td></tr>"

    mitre_html = "".join(
        f"<a class='tag' href='{esc(t['url'])}' target='_blank'>{esc(t['id'])} — {esc(t['name'])}</a>"
        for t in mitre
    ) or "<span class='muted'>None mapped</span>"

    ioc_rows = "".join(
        f"<tr><td><code>{esc(k)}</code></td><td><code>{esc(defang(v) if k in {'urls','domains','ips','senders'} else v)}</code></td></tr>"
        for k, vals in iocs.items()
        for v in vals
    ) or "<tr><td colspan='2' class='muted'>No IOCs extracted.</td></tr>"

    ai = (rd.get("metadata") or {}).get("ai_analysis")
    ai_html = ""
    if isinstance(ai, dict) and ai.get("reason"):
        kf_html = (
            "<ul>" + "".join(f"<li>{esc(str(k))}</li>" for k in (ai.get("key_findings") or [])) + "</ul>"
            if ai.get("key_findings") else ""
        )
        fp_html = f"<p class='muted'><strong>False-positive notes:</strong> {esc(str(ai['false_positive_notes']))}</p>" if ai.get("false_positive_notes") else ""
        ns_html = (
            "<p><strong>Suggested Actions:</strong></p><ul>" + "".join(f"<li>{esc(str(n))}</li>" for n in (ai.get("recommended_next_steps") or [])) + "</ul>"
            if ai.get("recommended_next_steps") else ""
        )
        ai_html = (
            f"<section class='card'><h2>AI Summary, Reasoning &amp; Suggested Actions</h2>"
            f"<p><strong>{esc(str(ai.get('title','')))}</strong> "
            f"<span class='tag'>{esc(str(ai.get('provider','')))} / {esc(str(ai.get('model','')))} • {esc(str(ai.get('direction','')))}</span></p>"
            f"<p>{esc(str(ai.get('reason','')))}</p>{kf_html}{fp_html}{ns_html}</section>"
        )

    driven = rd.get("driven_by_display_name")
    driven_html = f"<div class='muted' style='margin-top:4px;'>Driven by nested artifact: <strong>{esc(str(driven))}</strong></div>" if driven else ""
    children_html = ""
    if rd.get("children"):
        children_html = f"<section class='card'><h2>Nested Artifacts</h2>{_render_html_children(rd['children'])}</section>"

    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Triage Report — {esc(str(rd.get('display_name','')))}</title>
<style>
body{{font-family:system-ui,-apple-system,sans-serif;background:#f8fafc;color:#0f172a;margin:0;padding:24px;}}
main{{max-width:960px;margin:0 auto;}}
.card{{background:#fff;border:1px solid #e2e8f0;border-radius:10px;padding:18px;margin-bottom:16px;}}
.grid{{display:grid;grid-template-columns:1fr 1fr 1fr;gap:16px;}}
.big{{font-size:32px;font-weight:700;color:{color};}}
.muted{{color:#64748b;font-size:12px;}}
.tag{{display:inline-block;background:#eff6ff;color:#1d4ed8;border:1px solid #bfdbfe;padding:3px 8px;border-radius:999px;font-size:12px;margin:2px;text-decoration:none;}}
table{{width:100%;border-collapse:collapse;font-size:13px;}}
th,td{{text-align:left;padding:7px 8px;border-bottom:1px solid #e2e8f0;vertical-align:top;}}
.dir-malicious{{color:#dc2626;font-weight:600;}}.dir-benign{{color:#16a34a;font-weight:600;}}
@media print{{body{{background:#fff;padding:0;}}.card{{break-inside:avoid;}}}}
</style></head><body><main>
<section class="card">
  <div class="muted">triagetool case report • {esc(str(rd.get('timestamp','')))} • schema {esc(str(rd.get('schema_version','')))}</div>
  <h1 style="margin:6px 0;">{esc(str(rd.get('display_name','')))}</h1>
  <div class="muted"><code>{esc(str(rd.get('artifact_id','')))}</code> ({esc(str(rd.get('artifact_type','')))})</div>
  {driven_html}
  <div class="grid" style="margin-top:16px;">
    <div><div class="muted">RISK SCORE</div><div class="big">{risk:.2f} / 10</div><div><strong>{esc(str(rd.get('verdict','')))}</strong></div></div>
    <div><div class="muted">CONFIDENCE</div><div class="big" style="color:#2563eb;">{conf*100:.0f}%</div><div><strong>{esc(str(rd.get('confidence_label','')))}</strong></div></div>
    <div><div class="muted">RECOMMENDED ACTION</div><div style="font-size:18px;font-weight:700;margin-top:10px;">{esc(str(rd.get('recommended_action','')))}</div></div>
  </div>
</section>
{ai_html}
{children_html}
<section class="card"><h2>MITRE ATT&amp;CK Techniques</h2><div>{mitre_html}</div></section>
<section class="card"><h2>Signals &amp; Evidence</h2><table><thead><tr><th>Dir</th><th>Sev</th><th>Source</th><th>Finding</th><th>Ref</th></tr></thead><tbody>{sig_rows}</tbody></table></section>
<section class="card"><h2>Defanged IOCs</h2><table><thead><tr><th>Type</th><th>Value (defanged)</th></tr></thead><tbody>{ioc_rows}</tbody></table></section>
</main></body></html>"""


def to_client_summary_html(client_name: str, items: List[dict]) -> str:
    """Render a clean printable executive triage summary across a client's recent scans."""
    esc = html.escape
    total = len(items)
    high_plus = sum(1 for i in items if i.get("verdict") in {"HIGH_RISK", "MALICIOUS"})
    susp = sum(1 for i in items if i.get("verdict") == "SUSPICIOUS")
    low_ben = sum(1 for i in items if i.get("verdict") in {"LOW_RISK", "BENIGN"})
    rows = "".join(
        f"<tr><td><strong>{esc(str(i.get('display_name','')))}</strong></td>"
        f"<td>{esc(str(i.get('artifact_type','')))}</td>"
        f"<td>{float(i.get('risk_score',0)):.2f}</td>"
        f"<td><strong>{esc(str(i.get('verdict','')))}</strong></td>"
        f"<td>{esc(str(i.get('feedback_label') or '—'))}</td></tr>"
        for i in items
    ) or "<tr><td colspan='5'>No scans recorded for this client yet.</td></tr>"
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Executive Triage Summary — {esc(client_name)}</title>
<style>
body{{font-family:system-ui,-apple-system,sans-serif;background:#f8fafc;color:#0f172a;padding:24px;margin:0;}}
main{{max-width:960px;margin:0 auto;}}
.card{{background:#fff;border:1px solid #e2e8f0;border-radius:10px;padding:18px;margin-bottom:16px;}}
.grid{{display:grid;grid-template-columns:repeat(4,1fr);gap:14px;}}
.big{{font-size:28px;font-weight:700;}}
.muted{{color:#64748b;font-size:12px;}}
table{{width:100%;border-collapse:collapse;font-size:13px;}}
th,td{{text-align:left;padding:8px;border-bottom:1px solid #e2e8f0;}}
</style></head><body><main>
<section class="card">
  <div class="muted">triagetool • Executive Client Summary</div>
  <h1 style="margin:6px 0;">{esc(client_name)}</h1>
  <div class="grid" style="margin-top:14px;">
    <div><div class="muted">TOTAL SCANNED</div><div class="big">{total}</div></div>
    <div><div class="muted">HIGH / MALICIOUS</div><div class="big" style="color:#dc2626;">{high_plus}</div></div>
    <div><div class="muted">SUSPICIOUS</div><div class="big" style="color:#d97706;">{susp}</div></div>
    <div><div class="muted">BENIGN / LOW</div><div class="big" style="color:#16a34a;">{low_ben}</div></div>
  </div>
</section>
<section class="card"><h2>Recent Triaged Artifacts</h2>
<table><thead><tr><th>Artifact</th><th>Type</th><th>Risk</th><th>Verdict</th><th>Analyst Label</th></tr></thead><tbody>{rows}</tbody></table>
</section></main></body></html>"""


def to_case_brief_html(case: dict) -> str:
    """Render a printable combined Client Incident Case Brief across all scans linked to a case."""
    import datetime

    esc = html.escape
    scans = case.get("scans") or []
    all_iocs: Dict[str, set] = {"sha256": set(), "md5": set(), "urls": set(), "domains": set(), "ips": set(), "senders": set()}
    all_mitre: Dict[str, dict] = {}
    for s in scans:
        rep = s.get("report") or {}
        if rep:
            ci = collect_iocs(rep)
            for k in all_iocs:
                for v in (ci.get(k) or []):
                    all_iocs[k].add(v)
            for m in map_mitre_techniques(rep):
                all_mitre[m["id"]] = m

    timeline_rows = "".join(
        f"<tr><td>{esc(datetime.datetime.fromtimestamp(int(s.get('ts', 0))).strftime('%Y-%m-%d %H:%M'))}</td>"
        f"<td><strong>{esc(str(s.get('display_name', '')))}</strong></td>"
        f"<td>{esc(str(s.get('artifact_type', '')))}</td>"
        f"<td>{float(s.get('risk_score', 0)):.2f}</td>"
        f"<td><strong>{esc(str(s.get('verdict', '')))}</strong></td></tr>"
        for s in scans
    ) or "<tr><td colspan='5'>No artifacts linked to this case yet.</td></tr>"

    mitre_html = "".join(
        f"<a class='tag' href='{esc(m['url'])}' target='_blank'>{esc(m['id'])} — {esc(m['name'])}</a>"
        for m in sorted(all_mitre.values(), key=lambda x: x["id"])
    ) or "<span class='muted'>None mapped</span>"

    ioc_rows = "".join(
        f"<tr><td><code>{esc(k)}</code></td><td><code>{esc(defang(v) if k in {'urls','domains','ips','senders'} else v)}</code></td></tr>"
        for k, vals in all_iocs.items() for v in sorted(vals)[:30]
    ) or "<tr><td colspan='2' class='muted'>No IOCs extracted.</td></tr>"

    metrics = case.get("metrics") or {}
    assets = case.get("assets") or []
    ir_timeline = case.get("timeline") or []
    tasks = case.get("tasks") or []
    events = case.get("events") or []

    for ev in events:
        mitre_d = ev.get("mitre") if isinstance(ev.get("mitre"), dict) else {}
        for mid in (mitre_d.get("id") or []):
            tid = str(mid).strip()
            if tid and tid not in all_mitre:
                all_mitre[tid] = {
                    "id": tid,
                    "name": tid,
                    "url": f"https://attack.mitre.org/techniques/{tid.replace('.', '/')}/",
                }

    event_rows_list = []
    for ev in events:
        occ = int(ev.get("occurrences") or 1)
        occ_tag = f" <span class='tag'>×{occ}</span>" if occ > 1 else ""
        host_txt = esc(str(ev.get("agent_name") or "")) + (f" ({esc(str(ev.get('agent_ip')))})" if ev.get("agent_ip") else "")
        user_txt = esc(
            f"{ev.get('srcuser')} → {ev.get('dstuser')}"
            if (ev.get("srcuser") and ev.get("dstuser") and ev.get("srcuser") != ev.get("dstuser"))
            else str(ev.get("username") or ev.get("srcuser") or ev.get("dstuser") or "—")
        )
        ctx_parts = []
        if ev.get("command_line"):
            ctx_parts.append(f"<strong>Cmd:</strong> <code>{esc(str(ev['command_line'])[:220])}</code>")
        if ev.get("file_path"):
            ctx_parts.append(f"<strong>File:</strong> <code>{esc(str(ev['file_path']))}</code>")
        if ev.get("rootcheck_title"):
            ctx_parts.append(f"<strong>Finding:</strong> {esc(str(ev['rootcheck_title']))}")
        if ev.get("full_log"):
            ctx_parts.append(f"<div class='muted' style='margin-top:3px;'>{esc(str(ev['full_log'])[:220])}</div>")
        event_rows_list.append(
            f"<tr><td><code>{esc(str(ev.get('last_seen') or ''))}</code>{occ_tag}</td>"
            f"<td><strong>{host_txt or '—'}</strong></td>"
            f"<td>Rule {esc(str(ev.get('rule_id') or '?'))} (L{int(ev.get('rule_level') or 0)})<br><span class='muted'>{esc(str(ev.get('rule_description') or ''))}</span></td>"
            f"<td>{user_txt}</td>"
            f"<td>{'<br>'.join(ctx_parts) or '<span class=muted>—</span>'}</td></tr>"
        )
    events_section = (
        f"<section class=\"card\"><h2>SIEM Telemetry Events ({len(events)} unique, {sum(int(e.get('occurrences') or 1) for e in events)} total)</h2>"
        f"<table><thead><tr><th>Last Seen</th><th>Host</th><th>Rule</th><th>User</th><th>Command / Context / Log</th></tr></thead>"
        f"<tbody>{''.join(event_rows_list)}</tbody></table></section>"
        if events else ""
    )

    asset_rows = "".join(
        f"<tr><td><code>{esc(str(a.get('asset_type', '')))}</code></td>"
        f"<td><strong>{esc(str(a.get('identifier', '')))}</strong></td>"
        f"<td>{esc(str(a.get('criticality', 'standard')))}</td>"
        f"<td>{esc(str(a.get('privilege', 'standard')))}</td>"
        f"<td><strong>{esc(str(a.get('containment_status', 'uncontained')).upper())}</strong></td>"
        f"<td>{esc(str(a.get('notes') or ''))}</td></tr>"
        for a in assets
    ) or "<tr><td colspan='6' class='muted'>No affected assets or identities recorded.</td></tr>"

    ir_tl_rows = "".join(
        f"<tr><td><code>{esc(str(ev.get('event_time', '')))}</code></td>"
        f"<td><span class='tag'>{esc(str(ev.get('phase', 'note')).upper())}</span></td>"
        f"<td><strong>{esc(str(ev.get('title', '')))}</strong></td>"
        f"<td>{esc(str(ev.get('details') or ''))}</td></tr>"
        for ev in ir_timeline
    ) or "<tr><td colspan='4' class='muted'>No incident timeline events logged.</td></tr>"

    task_rows = "".join(
        f"<tr><td>{'✓' if int(t.get('completed') or 0) == 1 else '☐'}</td>"
        f"<td><code>{esc(str(t.get('phase', '')))}</code></td>"
        f"<td>{esc(str(t.get('title', '')))}</td>"
        f"<td>{esc(str(t.get('completed_at') or 'Pending'))}</td></tr>"
        for t in tasks
    ) or "<tr><td colspan='4' class='muted'>No response playbook tasks assigned.</td></tr>"

    pir_html = ""
    if any(case.get(k) for k in ("initial_access_vector", "root_cause", "control_gaps", "lessons_learned")):
        pir_html = f"""<section class="card"><h2>Post-Incident Review (PIR)</h2>
  <p><strong>Initial Access Vector:</strong> {esc(str(case.get('initial_access_vector') or '—'))}</p>
  <p><strong>Root Cause:</strong><br>{esc(str(case.get('root_cause') or '—')).replace(chr(10), '<br>')}</p>
  <p><strong>Control / Detection Gaps:</strong><br>{esc(str(case.get('control_gaps') or '—')).replace(chr(10), '<br>')}</p>
  <p><strong>Lessons Learned &amp; Hardening:</strong><br>{esc(str(case.get('lessons_learned') or '—')).replace(chr(10), '<br>')}</p>
</section>"""

    notes_html = esc(str(case.get("notes") or "No analyst notes recorded.")).replace("\n", "<br>")
    lead_html = f" • Lead: {esc(str(case.get('lead_analyst')))}" if case.get("lead_analyst") else ""
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Incident Case Brief — {esc(str(case.get('title', 'Case')))}</title>
<style>
body{{font-family:system-ui,-apple-system,sans-serif;background:#f8fafc;color:#0f172a;padding:24px;margin:0;}}
main{{max-width:980px;margin:0 auto;}}
.card{{background:#fff;border:1px solid #e2e8f0;border-radius:10px;padding:18px;margin-bottom:16px;}}
.kpis{{display:grid;grid-template-columns:repeat(4,1fr);gap:10px;margin-top:12px;}}
.kpi{{background:#f8fafc;border:1px solid #e2e8f0;border-radius:8px;padding:10px;}}
.kpi .lbl{{font-size:11px;text-transform:uppercase;color:#64748b;}}
.kpi .val{{font-size:18px;font-weight:700;margin-top:2px;}}
.muted{{color:#64748b;font-size:12px;}}
.tag{{display:inline-block;background:#eff6ff;color:#1d4ed8;border:1px solid #bfdbfe;padding:3px 8px;border-radius:999px;font-size:12px;margin:2px;text-decoration:none;}}
table{{width:100%;border-collapse:collapse;font-size:13px;}}
th,td{{text-align:left;padding:8px;border-bottom:1px solid #e2e8f0;word-break:break-word;}}
@media print{{body{{background:#fff;padding:0;}}.card{{break-inside:avoid;}}}}
</style></head><body><main>
<section class="card">
  <div class="muted">triagetool • Combined Incident Case Brief • Client: {esc(str(case.get('client_name') or 'Default'))}{lead_html}</div>
  <h1 style="margin:6px 0;">Case #{case.get('id')}: {esc(str(case.get('title', '')))}</h1>
  <div><span class="tag">Status: {esc(str(case.get('status', 'OPEN')))}</span> <span class="tag">Severity: {esc(str(case.get('severity', 'MEDIUM')))}</span> <span class="tag">{len(scans)} Linked Artifact(s)</span></div>
  <div class="kpis">
    <div class="kpi"><div class="lbl">Dwell Time</div><div class="val">{esc(str(metrics.get('dwell_label') or '—'))}</div></div>
    <div class="kpi"><div class="lbl">MTTC (Contain)</div><div class="val">{esc(str(metrics.get('mttc_label') or '—'))}</div></div>
    <div class="kpi"><div class="lbl">Assets Contained</div><div class="val">{metrics.get('assets_contained', 0)} / {metrics.get('assets_total', 0)}</div></div>
    <div class="kpi"><div class="lbl">Playbook Progress</div><div class="val">{metrics.get('playbook_pct', 0)}%</div></div>
  </div>
  <div style="margin-top:12px;font-size:13.5px;line-height:1.5;"><strong>Analyst Notes:</strong><br>{notes_html}</div>
</section>
<section class="card"><h2>Blast Radius — Affected Assets &amp; Identities</h2>
<table><thead><tr><th>Type</th><th>Identifier</th><th>Criticality</th><th>Privilege</th><th>Containment</th><th>Notes</th></tr></thead><tbody>{asset_rows}</tbody></table>
</section>
<section class="card"><h2>Incident &amp; Response Timeline</h2>
<table><thead><tr><th>Time (UTC)</th><th>Phase</th><th>Event</th><th>Details</th></tr></thead><tbody>{ir_tl_rows}</tbody></table>
</section>
{events_section}
<section class="card"><h2>Linked Artifacts ({len(scans)})</h2>
<table><thead><tr><th>Time</th><th>Artifact</th><th>Type</th><th>Risk</th><th>Verdict</th></tr></thead><tbody>{timeline_rows}</tbody></table>
</section>
<section class="card"><h2>Response Playbook Checklist</h2>
<table><thead><tr><th>Done</th><th>Phase</th><th>Task</th><th>Completed (UTC)</th></tr></thead><tbody>{task_rows}</tbody></table>
</section>
{pir_html}
<section class="card"><h2>Combined MITRE ATT&amp;CK Techniques</h2><div>{mitre_html}</div></section>
<section class="card"><h2>Combined Defanged IOCs</h2><table><thead><tr><th>Type</th><th>Value (defanged)</th></tr></thead><tbody>{ioc_rows}</tbody></table></section>
</main></body></html>"""
