# Wazuh SIEM + Sysmon Integration for triagetool

Forward high-severity Wazuh / Sysmon / FIM alerts directly into `triagetool` for automatic triage, scoring, Incident Case creation, and Blast Radius population (Windows host + user account).

## 1. Start `triagetool` Listening for Your Wazuh Manager
If Wazuh runs on the same machine:
```bash
python3 -m triagetool serve --no-browser
```
If Wazuh runs on another VM on your homelab LAN (set an optional shared token):
```bash
export TRIAGETOOL_WAZUH_TOKEN="change-me-homelab-secret"
python3 -m triagetool serve --host 0.0.0.0 --port 8765 --no-browser
```

## 2. Install the Wazuh Integration Script (on Wazuh Manager)
```bash
sudo cp integrations/wazuh/custom-triagetool.py /var/ossec/integrations/custom-triagetool
sudo chmod 750 /var/ossec/integrations/custom-triagetool
sudo chown root:wazuh /var/ossec/integrations/custom-triagetool
```

## 3. Add `<integration>` to `/var/ossec/etc/ossec.conf`
```xml
<integration>
  <name>custom-triagetool</name>
  <hook_url>http://<TRIAGETOOL_IP>:8765/api/integrations/wazuh</hook_url>
  <api_key>change-me-homelab-secret</api_key>
  <level>7</level>
  <alert_format>json</alert_format>
</integration>
```
Then restart Wazuh Manager:
```bash
sudo systemctl restart wazuh-manager
```

## 4. Test Immediately with `curl`
```bash
curl -X POST http://127.0.0.1:8765/api/integrations/wazuh \
  -H "Content-Type: application/json" \
  -d '{
    "id": "1735412400.1",
    "timestamp": "2026-12-28T22:00:00Z",
    "agent": {"id": "001", "name": "WIN11-LAB", "ip": "192.168.1.50"},
    "rule": {"id": "61603", "level": 10, "description": "Sysmon - Suspicious PowerShell Command"},
    "data": {"win": {"system": {"eventID": "1"}, "eventdata": {
      "user": "WIN11-LAB\\Analyst",
      "image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
      "commandLine": "powershell.exe -nop -w hidden -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBiAEMAbABpAGUAbgB0ACkA",
      "hashes": "SHA256=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    }}}
  }'
```
Open `http://127.0.0.1:8765` → **Cases** to see the auto-created Incident Case, populated **Blast Radius** (`WIN11-LAB` + `WIN11-LAB\Analyst`), **Timeline**, and **Respond & Hunt** Wazuh DQL + `local_rules.xml` detections.
