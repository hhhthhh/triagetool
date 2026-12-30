#!/usr/bin/env python3
"""Wazuh Manager custom integration script for triagetool (pure Python stdlib).

Install on Wazuh Manager:
  sudo cp custom-triagetool.py /var/ossec/integrations/custom-triagetool
  sudo chmod 750 /var/ossec/integrations/custom-triagetool
  sudo chown root:wazuh /var/ossec/integrations/custom-triagetool

Add to /var/ossec/etc/ossec.conf inside <ossec_config>:
  <integration>
    <name>custom-triagetool</name>
    <hook_url>http://<TRIAGETOOL_HOST>:8765/api/integrations/wazuh</hook_url>
    <api_key>OPTIONAL_SHARED_TOKEN</api_key>
    <level>7</level>
    <alert_format>json</alert_format>
  </integration>
"""

import json
import sys
import urllib.request


def main() -> int:
    if len(sys.argv) == 3:
        alert_file = sys.argv[1]
        api_key = ""
        hook_url = sys.argv[2]
    elif len(sys.argv) >= 4:
        alert_file = sys.argv[1]
        api_key = sys.argv[2]
        hook_url = sys.argv[3]
    else:
        return 1

    with open(alert_file, "r", encoding="utf-8", errors="replace") as fh:
        alert = json.load(fh)

    headers = {"Content-Type": "application/json", "User-Agent": "wazuh-triagetool/1.0"}
    if api_key and api_key != "none":
        headers["X-TriageTool-Token"] = api_key

    req = urllib.request.Request(
        hook_url,
        data=json.dumps(alert).encode("utf-8"),
        headers=headers,
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            return 0 if 200 <= resp.status < 300 else 1
    except Exception as exc:
        sys.stderr.write(f"custom-triagetool error: {exc}\n")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
