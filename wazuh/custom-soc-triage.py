#!/usr/bin/env python3
"""
Wazuh Manager Custom Integration Script.
Deploy to: /var/ossec/integrations/custom-soc-triage
Permissions: chown root:wazuh /var/ossec/integrations/custom-soc-triage && chmod 750 /var/ossec/integrations/custom-soc-triage
"""
import json
import sys
import requests


def main() -> None:
    if len(sys.argv) < 4:
        sys.exit(1)

    alert_file_path = sys.argv[1]
    api_key = sys.argv[2]
    hook_url = sys.argv[3]

    with open(alert_file_path, "r", encoding="utf-8") as f:
        alert_json = json.load(f)

    headers = {
        "Content-Type": "application/json",
        "X-SOC-API-Key": api_key,
    }
    resp = requests.post(hook_url, json=alert_json, headers=headers, timeout=30)
    resp.raise_for_status()


if __name__ == "__main__":
    main()
