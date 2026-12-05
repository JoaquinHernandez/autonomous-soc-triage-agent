from typing import Any, Dict, List
import httpx
from app.config import settings


async def enrich_iocs_misp(iocs: Dict[str, List[str]]) -> Dict[str, Any]:
    if not settings.misp_url or not settings.misp_api_key:
        return {"status": "skipped", "reason": "MISP not configured", "matches": []}

    values: List[str] = (
        iocs.get("public_ips", [])
        + iocs.get("sha256", [])
        + iocs.get("md5", [])
        + iocs.get("domains", [])
    )
    if not values:
        return {"status": "ok", "matches": []}

    url = f"{settings.misp_url.rstrip('/')}/attributes/restSearch"
    headers = {
        "Authorization": settings.misp_api_key,
        "Accept": "application/json",
        "Content-Type": "application/json",
    }
    payload = {
        "returnFormat": "json",
        "value": values,
        "includeEventTags": True,
        "limit": 50,
    }

    try:
        async with httpx.AsyncClient(
            verify=settings.misp_verify_tls, timeout=15.0, follow_redirects=False
        ) as client:
            resp = await client.post(url, headers=headers, json=payload)
            resp.raise_for_status()
            data = resp.json()
            attributes = data.get("response", {}).get("Attribute", [])
            matches = [
                {
                    "type": attr.get("type"),
                    "value": attr.get("value"),
                    "category": attr.get("category"),
                    "event_id": attr.get("event_id"),
                    "comment": attr.get("comment", ""),
                }
                for attr in attributes
            ]
            return {"status": "ok", "match_count": len(matches), "matches": matches}
    except Exception as exc:
        return {"status": "error", "error": str(exc), "matches": []}
