from app.guards import SafeResponse
from app.models import Finding

_SESSION_COOKIE_KEYWORDS = (
    "session",
    "sess",
    "sid",
    "auth",
    "token",
    "jwt",
    "phpsessid",
    "jsessionid",
    "asp.net_sessionid",
    "connect.sid",
    "csrf",
    "xsrf",
)


def _looks_like_session_cookie(name: str) -> bool:
    lower = name.strip().lower()
    return any(keyword in lower for keyword in _SESSION_COOKIE_KEYWORDS)


def check_cookies(response: SafeResponse | None) -> list[Finding]:
    if response is None:
        return []

    set_cookie_headers = response.headers.get_list("set-cookie")
    if not set_cookie_headers:
        return [
            Finding(
                check_id="cookies_security",
                severity="pass",
                title="No insecure session cookies on homepage",
                detail="No Set-Cookie headers were sent on the homepage.",
                fix="No action needed.",
            )
        ]

    findings: list[Finding] = []
    session_cookies_checked = 0

    for raw_cookie in set_cookie_headers:
        parts = [p.strip() for p in raw_cookie.split(";") if p.strip()]
        if not parts or "=" not in parts[0]:
            continue

        cookie_name = parts[0].split("=", 1)[0].strip()
        if not _looks_like_session_cookie(cookie_name):
            continue

        session_cookies_checked += 1
        attr_names = {p.split("=", 1)[0].strip().lower() for p in parts[1:]}
        missing: list[str] = []
        if "secure" not in attr_names:
            missing.append("Secure")
        if "httponly" not in attr_names:
            missing.append("HttpOnly")
        if "samesite" not in attr_names:
            missing.append("SameSite")

        if missing:
            findings.append(
                Finding(
                    check_id=f"cookie_{cookie_name.lower()}",
                    severity="medium",
                    title=f"Session cookie '{cookie_name}' missing security flags",
                    detail=f"Cookie '{cookie_name}' is missing: {', '.join(missing)}.",
                    fix=f"Set Secure, HttpOnly, and SameSite=Lax (or Strict) attributes on the '{cookie_name}' Set-Cookie header.",
                )
            )

    if session_cookies_checked > 0 and not findings:
        findings.append(
            Finding(
                check_id="cookies_security",
                severity="pass",
                title="Session cookies have required security flags",
                detail="All session-like cookies include Secure, HttpOnly, and SameSite.",
                fix="No action needed.",
            )
        )
    elif session_cookies_checked == 0:
        findings.append(
            Finding(
                check_id="cookies_security",
                severity="pass",
                title="No insecure session cookies on homepage",
                detail="No session-like cookies were set on the homepage.",
                fix="No action needed.",
            )
        )

    return findings
