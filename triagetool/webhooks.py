"""Optional webhook alerting (Slack / Discord / Teams compatible JSON)."""

from __future__ import annotations

import json
import urllib.request
from typing import Any, Dict


def send_webhook_alert(webhook_url: str, result_dict: Dict[str, Any], *, min_risk: float = 7.0) -> bool:
    """Post a concise alert card if risk_score >= min_risk. Returns True if sent."""
    url = (webhook_url or "").strip()
    if not url or not url.startswith(("https://", "http://")):
        return False
    risk = float(result_dict.get("risk_score", 0.0))
    if risk < min_risk:
        return False

    name = result_dict.get("display_name", "artifact")
    verdict = result_dict.get("verdict", "SUSPICIOUS")
    conf = round(float(result_dict.get("confidence", 0.0)) * 100)
    action = result_dict.get("recommended_action", "MANUAL_REVIEW")
    atype = result_dict.get("artifact_type", "unknown")

    text = (
        f"[triagetool] {verdict} — {name} ({atype})\n"
        f"Risk: {risk:.2f}/10.0 | Confidence: {conf}% | Action: {action}"
    )
    payload = {"text": text, "content": text}  # `text` = Slack/Teams, `content` = Discord
    try:
        req = urllib.request.Request(
            url,
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json", "User-Agent": "triagetool/0.1"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=5) as resp:
            return 200 <= resp.status < 300
    except Exception:
        return False
