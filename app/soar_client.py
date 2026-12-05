import uuid
from typing import Any, Dict, List
import httpx
from app.config import settings

SEVERITY_MAP = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}


async def escalate_to_thehive(
    alert: Dict[str, Any], triage: Dict[str, Any], iocs: Dict[str, List[str]]
) -> Dict[str, Any]:
    if not settings.thehive_url or not settings.thehive_api_key:
        return {"status": "skipped", "reason": "TheHive not configured"}

    rule = alert.get("rule", {})
    agent = alert.get("agent", {})
    observables = []

    for ip in iocs.get("public_ips", []):
        observables.append({"dataType": "ip", "data": ip, "tlp": 2, "ioc": True})
    for domain in iocs.get("domains", []):
        observables.append({"dataType": "domain", "data": domain, "tlp": 2, "ioc": True})
    for h in iocs.get("sha256", []) + iocs.get("md5", []):
        observables.append({"dataType": "hash", "data": h, "tlp": 2, "ioc": True})

    description = (
        f"**AI Verdict:** {triage.get('verdict')} (Confidence: {triage.get('confidence')}%)\n\n"
        f"**Summary:** {triage.get('summary')}\n\n"
        f"**MITRE ATT&CK:** {', '.join(triage.get('mitre_attack', []))}\n\n"
        f"**Recommended Actions:**\n"
        + "\n".join(f"- {a}" for a in triage.get("recommended_actions", []))
        + f"\n\n**Wazuh Agent:** {agent.get('name', 'unknown')} ({agent.get('id', 'n/a')})"
    )

    payload = {
        "type": "wazuh-ai-triage",
        "source": "Autonomous-SOC-Agent",
        "sourceRef": str(alert.get("id") or uuid.uuid4()),
        "title": f"[{triage.get('severity', 'MEDIUM')}] {rule.get('description', 'Wazuh Alert')}",
        "description": description,
        "severity": SEVERITY_MAP.get(triage.get("severity", "MEDIUM"), 2),
        "tlp": 2,
        "tags": ["ai-triaged", triage.get("verdict", "UNKNOWN").lower()],
        "observables": observables,
    }

    url = f"{settings.thehive_url.rstrip('/')}/api/v1/alert"
    headers = {
        "Authorization": f"Bearer {settings.thehive_api_key}",
        "Content-Type": "application/json",
    }

    try:
        async with httpx.AsyncClient(
            verify=settings.thehive_verify_tls, timeout=15.0
        ) as client:
            resp = await client.post(url, headers=headers, json=payload)
            resp.raise_for_status()
            return {"status": "escalated", "thehive_id": resp.json().get("_id")}
    except Exception as exc:
        return {"status": "error", "error": str(exc)}


async def escalate_to_shuffle(
    alert: Dict[str, Any], triage: Dict[str, Any], iocs: Dict[str, List[str]]
) -> Dict[str, Any]:
    if not settings.shuffle_webhook_url:
        return {"status": "skipped", "reason": "Shuffle not configured"}

    try:
        async with httpx.AsyncClient(timeout=15.0) as client:
            resp = await client.post(
                settings.shuffle_webhook_url,
                json={"triage": triage, "iocs": iocs, "wazuh_alert": alert},
            )
            resp.raise_for_status()
            return {"status": "escalated", "http_status": resp.status_code}
    except Exception as exc:
        return {"status": "error", "error": str(exc)}
