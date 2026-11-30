import hmac
from fastapi import FastAPI, Header, HTTPException
from app.config import get_settings
from app.db import (
    complete_scan,
    create_running_scan,
    fail_scan,
    get_domain,
    get_supabase_client,
    has_recent_scan,
)
from app.models import ScanRequest
from app.scanner import run_scan

app = FastAPI(title="Readiness Scanner Worker")


@app.get("/health")
def health() -> dict[str, bool]:
    return {"ok": True}


@app.post("/scan")
async def scan_domain(
    payload: ScanRequest,
    x_worker_secret: str | None = Header(default=None, alias="X-Worker-Secret"),
) -> dict:
    settings = get_settings()

    if not x_worker_secret or not hmac.compare_digest(
        x_worker_secret, settings.worker_secret
    ):
        raise HTTPException(status_code=401, detail="Unauthorized")

    db = get_supabase_client(settings)
    domain_id = str(payload.domain_id)

    domain = get_domain(db, domain_id)
    if domain is None:
        raise HTTPException(status_code=404, detail="Domain not found")

    if domain.get("verified") is not True:
        raise HTTPException(status_code=403, detail="Domain is not verified")

    if has_recent_scan(db, domain_id, minutes=5):
        raise HTTPException(
            status_code=429,
            detail="A scan for this domain started within the last 5 minutes.",
        )

    scan_id = create_running_scan(db, domain_id)
    try:
        findings, score = await run_scan(domain["hostname"])
        complete_scan(db, scan_id, score, findings)
    except Exception:
        try:
            fail_scan(db, scan_id)
        except Exception:
            pass
        raise HTTPException(status_code=500, detail="Scan failed.")

    return {
        "scan_id": scan_id,
        "status": "done",
        "score": score,
        "findings_count": len(findings),
    }
