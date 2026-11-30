import re
import secrets
from dataclasses import dataclass
from app.guards import SafeHttpClient, SafeResponse
from app.models import Finding

_ENV_LINE_RE = re.compile(r"^[A-Z_][A-Z0-9_]*=.*", re.MULTILINE)


@dataclass(frozen=True)
class Soft404Baseline:
    status_code: int
    body_length: int
    body_sample: bytes


def _is_html(resp: SafeResponse) -> bool:
    content_type = resp.headers.get("content-type", "").lower()
    if "text/html" in content_type or "application/xhtml" in content_type:
        return True
    head = resp.body[:512].lstrip().lower()
    return head.startswith(b"<!doctype html") or head.startswith(b"<html")


def matches_soft_404(resp: SafeResponse, baseline: Soft404Baseline | None) -> bool:
    """Return True if a 200 response looks like the site's soft-404 catch-all page."""
    if baseline is None or baseline.status_code != 200 or resp.status_code != 200:
        return False

    if resp.body == baseline.body_sample:
        return True

    # Similar length catch-all HTML page
    if _is_html(resp) and baseline.body_length > 0:
        diff = abs(len(resp.body) - baseline.body_length)
        if diff <= max(64, int(baseline.body_length * 0.1)):
            return True

    return False


def _matches_expected_file(path: str, resp: SafeResponse) -> bool:
    if path == "/.git/HEAD":
        return resp.body.lstrip().startswith(b"ref:")
    if path == "/.env":
        if _is_html(resp):
            return False
        return bool(_ENV_LINE_RE.search(resp.text))
    if path == "/backup.zip":
        return resp.body.startswith(b"PK")
    if path == "/phpinfo.php":
        return "phpinfo()" in resp.text
    return False


_SENSITIVE_PATHS = [
    (
        "/.git/HEAD",
        "exposed_git_head",
        "Exposed .git/HEAD file",
        "The Git repository metadata (/.git/HEAD) is publicly accessible.",
        "Block access to /.git in your web server config (e.g. Nginx: location ~ /\\.git { deny all; }).",
    ),
    (
        "/.env",
        "exposed_env_file",
        "Exposed .env file",
        "The environment configuration file (/.env) is publicly accessible and may contain secrets.",
        "Remove /.env from the web root and block dotfile access in your web server config.",
    ),
    (
        "/backup.zip",
        "exposed_backup_zip",
        "Exposed backup.zip archive",
        "A backup archive (/backup.zip) is publicly downloadable.",
        "Remove /backup.zip from the public web root immediately.",
    ),
    (
        "/phpinfo.php",
        "exposed_phpinfo",
        "Exposed phpinfo.php page",
        "A phpinfo() diagnostic page (/phpinfo.php) is publicly accessible.",
        "Delete /phpinfo.php from the server.",
    ),
]


async def check_exposed_files(
    hostname: str, client: SafeHttpClient
) -> list[Finding]:
    findings: list[Finding] = []
    base_url = f"https://{hostname}"

    # 1. Calibrate soft-404 with a random nonexistent path
    baseline: Soft404Baseline | None = None
    probe_path = f"/__readiness_404_check_{secrets.token_hex(6)}"
    try:
        probe_resp = await client.get(f"{base_url}{probe_path}", follow_redirects=False)
        baseline = Soft404Baseline(
            status_code=probe_resp.status_code,
            body_length=len(probe_resp.body),
            body_sample=probe_resp.body,
        )
    except Exception:
        baseline = None

    # 2. Check each sensitive path
    exposed_count = 0
    for path, check_id, title, detail, fix in _SENSITIVE_PATHS:
        try:
            resp = await client.get(f"{base_url}{path}", follow_redirects=False)
        except Exception:
            continue

        if resp.status_code != 200:
            continue

        if matches_soft_404(resp, baseline):
            continue

        if _matches_expected_file(path, resp):
            exposed_count += 1
            findings.append(
                Finding(
                    check_id=check_id,
                    severity="critical",
                    title=title,
                    detail=detail,
                    fix=fix,
                )
            )

    if exposed_count == 0:
        findings.append(
            Finding(
                check_id="exposed_files_none",
                severity="pass",
                title="No common sensitive files exposed",
                detail="Checked /.git/HEAD, /.env, /backup.zip, and /phpinfo.php; none were exposed.",
                fix="No action needed.",
            )
        )

    return findings
