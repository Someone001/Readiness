from datetime import datetime, timedelta, timezone
from supabase import Client, create_client
from app.config import Settings
from app.models import Finding


def get_supabase_client(settings: Settings) -> Client:
    return create_client(settings.supabase_url, settings.supabase_service_key)


def get_domain(client: Client, domain_id: str) -> dict | None:
    response = (
        client.table("domains")
        .select("id, user_id, hostname, verified")
        .eq("id", domain_id)
        .limit(1)
        .execute()
    )
    rows = response.data or []
    return rows[0] if rows else None


def has_recent_scan(client: Client, domain_id: str, minutes: int = 5) -> bool:
    cutoff = (datetime.now(timezone.utc) - timedelta(minutes=minutes)).isoformat()
    response = (
        client.table("scans")
        .select("id")
        .eq("domain_id", domain_id)
        .gte("started_at", cutoff)
        .limit(1)
        .execute()
    )
    return bool(response.data)


def create_running_scan(client: Client, domain_id: str) -> str:
    now_iso = datetime.now(timezone.utc).isoformat()
    response = (
        client.table("scans")
        .insert(
            {
                "domain_id": domain_id,
                "status": "running",
                "started_at": now_iso,
            }
        )
        .execute()
    )
    rows = response.data or []
    if not rows:
        raise RuntimeError("Failed to create scan row.")
    return rows[0]["id"]


def complete_scan(
    client: Client, scan_id: str, score: int, findings: list[Finding]
) -> None:
    if findings:
        rows = [f.to_db_row(scan_id) for f in findings]
        client.table("findings").insert(rows).execute()

    now_iso = datetime.now(timezone.utc).isoformat()
    client.table("scans").update(
        {
            "status": "done",
            "score": score,
            "finished_at": now_iso,
        }
    ).eq("id", scan_id).execute()


def fail_scan(client: Client, scan_id: str) -> None:
    now_iso = datetime.now(timezone.utc).isoformat()
    client.table("scans").update(
        {
            "status": "failed",
            "finished_at": now_iso,
        }
    ).eq("id", scan_id).execute()
