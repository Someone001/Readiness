import os
from dataclasses import dataclass
from dotenv import load_dotenv

load_dotenv()


@dataclass(frozen=True)
class Settings:
    supabase_url: str
    supabase_service_key: str
    worker_secret: str


def get_settings() -> Settings:
    supabase_url = os.getenv("SUPABASE_URL", "").strip()
    supabase_service_key = os.getenv("SUPABASE_SERVICE_KEY", "").strip()
    worker_secret = os.getenv("WORKER_SECRET", "").strip()

    if not supabase_url or not supabase_service_key or not worker_secret:
        raise RuntimeError(
            "Missing required environment variables: SUPABASE_URL, SUPABASE_SERVICE_KEY, WORKER_SECRET"
        )

    return Settings(
        supabase_url=supabase_url,
        supabase_service_key=supabase_service_key,
        worker_secret=worker_secret,
    )
