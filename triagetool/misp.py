"""Two-way MISP REST connector (attribute lookup + one-click Event push)."""

from __future__ import annotations

import json
import urllib.request
from typing import Any, Dict

from .config import RuntimeConfig, category_weight
from .enrichment import collect_iocs, map_mitre_techniques
from .models.signals import ArtifactBundle, Signal


def _misp_request(url: str, api_key: str, payload: Dict[str, Any], timeout: int = 8) -> Dict[str, Any]:
    if not url.lower().startswith(("http://", "https://")):
        raise ValueError("MISP URL must start with http:// or https://")
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Authorization": api_key,
            "Accept": "application/json",
            "Content-Type": "application/json",
            "User-Agent": "triagetool/0.1",
        },
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8", errors="replace"))


def lookup_misp(bundle: ArtifactBundle, value: str, cfg: RuntimeConfig) -> None:
    """Query MISP `/attributes/restSearch` for matching indicators."""
    base = (cfg.misp_url or "").rstrip("/")
    key = (cfg.misp_api_key or "").strip()
    if not base or not key:
        return
    try:
        data = _misp_request(
            f"{base}/attributes/restSearch",
            key,
            {"value": value, "limit": 5, "enforceWarninglist": True},
            timeout=cfg.http_timeout,
        )
        attrs = (data.get("response") or {}).get("Attribute") or []
        if attrs:
            event_ids = sorted({str(a.get("event_id")) for a in attrs if a.get("event_id")})
            bundle.add_signal(
                Signal(
                    signal_id=f"{bundle.artifact_id[:12]}:misp_hit",
                    category="reputation",
                    source="misp",
                    title=f"MISP Match ({len(attrs)} attribute(s) in Event(s) {', '.join(event_ids[:3])})",
                    description="Indicator matched existing MISP threat-sharing intelligence.",
                    severity=0.92,
                    weight=category_weight(bundle.artifact_type, "reputation"),
                    reliability=0.94,
                    direction="malicious",
                    evidence_ref=f"misp:events:{','.join(event_ids[:3])}",
                    metadata={"engine_hits": 3, "misp_events": event_ids},
                )
            )
            bundle.mark_succeeded("misp")
        else:
            bundle.mark_no_data("misp")
    except Exception as exc:
        bundle.mark_failed("misp", str(exc))


def push_to_misp_event(result_dict: Dict[str, Any], cfg: RuntimeConfig) -> Dict[str, Any]:
    """Create a MISP Event populated with extracted IOCs and MITRE ATT&CK tags."""
    base = (cfg.misp_url or "").rstrip("/")
    key = (cfg.misp_api_key or "").strip()
    if not base or not key:
        raise ValueError("MISP URL and MISP API Key must be configured in API Keys first.")

    name = result_dict.get("display_name", "artifact")
    verdict = result_dict.get("verdict", "SUSPICIOUS")
    risk = float(result_dict.get("risk_score", 0.0))
    client_name = (result_dict.get("metadata") or {}).get("client_name") or "Default"
    iocs = collect_iocs(result_dict)
    mitre = map_mitre_techniques(result_dict)

    attributes = []
    for h in iocs.get("sha256") or []:
        attributes.append({"type": "sha256", "category": "Payload delivery", "value": h, "to_ids": True})
    for h in iocs.get("md5") or []:
        attributes.append({"type": "md5", "category": "Payload delivery", "value": h, "to_ids": True})
    for u in iocs.get("urls") or []:
        attributes.append({"type": "url", "category": "Network activity", "value": u, "to_ids": True})
    for d in iocs.get("domains") or []:
        attributes.append({"type": "domain", "category": "Network activity", "value": d, "to_ids": True})
    for ip in iocs.get("ips") or []:
        attributes.append({"type": "ip-dst", "category": "Network activity", "value": ip, "to_ids": True})

    tags = [{"name": f"misp-galaxy:mitre-attack-pattern=\"{t['name']} - {t['id']}\""} for t in mitre]
    tags.append({"name": f"triagetool:verdict=\"{verdict}\""})

    threat_level = 1 if risk >= 9.0 else (2 if risk >= 7.0 else 3)
    payload = {
        "Event": {
            "info": f"[triagetool] {verdict} ({risk:.2f}/10) — {name} [Client: {client_name}]",
            "threat_level_id": threat_level,
            "analysis": 1,
            "distribution": 0,  # Your organization only by default (safe!)
            "Attribute": attributes,
            "Tag": tags,
        }
    }
    resp = _misp_request(f"{base}/events/add", key, payload, timeout=cfg.http_timeout + 5)
    ev = resp.get("Event") or resp
    return {"ok": True, "event_id": ev.get("id"), "attributes_pushed": len(attributes), "tags_pushed": len(tags)}
