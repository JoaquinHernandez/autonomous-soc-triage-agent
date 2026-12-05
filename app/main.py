import hmac
from contextlib import asynccontextmanager
from typing import Any, Dict
from fastapi import Depends, FastAPI, Header, HTTPException, status
from app.config import settings
from app.ioc_extractor import extract_iocs
from app.llm_triage import run_llm_triage
from app.misp_client import enrich_iocs_misp
from app.soar_client import escalate_to_shuffle, escalate_to_thehive
from app.storage import init_db, list_recent_records, save_triage_record


@asynccontextmanager
async def lifespan(_app: FastAPI):
    init_db()
    yield


app = FastAPI(
    title="Autonomous Tier-1/Tier-2 SOC Triage Agent",
    version="1.0.0",
    lifespan=lifespan,
)


def verify_api_key(x_soc_api_key: str = Header(..., alias="X-SOC-API-Key")) -> None:
    if not hmac.compare_digest(x_soc_api_key, settings.soc_api_key):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid API key",
        )


@app.get("/health")
async def health() -> Dict[str, str]:
    return {"status": "ok"}


@app.post("/webhook/wazuh", dependencies=[Depends(verify_api_key)])
async def ingest_wazuh_alert(alert: Dict[str, Any]) -> Dict[str, Any]:
    iocs = extract_iocs(alert)
    misp_result = await enrich_iocs_misp(iocs)

    try:
        triage = await run_llm_triage(alert, iocs, misp_result)
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"LLM triage failed: {exc}")

    escalation: Dict[str, Any] = {"action": "archived_false_positive"}
    if triage.get("verdict") in {"TRUE_POSITIVE", "NEEDS_INVESTIGATION"}:
        escalation = {
            "thehive": await escalate_to_thehive(alert, triage, iocs),
            "shuffle": await escalate_to_shuffle(alert, triage, iocs),
        }

    save_triage_record(alert, triage, iocs, escalation)
    return {
        "triage": triage,
        "iocs": iocs,
        "misp": misp_result,
        "escalation": escalation,
    }


@app.get("/audit/recent", dependencies=[Depends(verify_api_key)])
async def recent_triage_logs(limit: int = 25) -> Dict[str, Any]:
    return {"records": list_recent_records(min(limit, 100))}
