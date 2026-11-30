from app.guards import SafeResponse
from app.models import Finding

_HEADER_SPECS = [
    {
        "check_id": "header_hsts",
        "header": "strict-transport-security",
        "display": "Strict-Transport-Security",
        "severity": "medium",
        "detail": "The Strict-Transport-Security (HSTS) header is missing, allowing downgrade attacks on first visit.",
        "fix": (
            "Nginx:\n"
            'add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;\n\n'
            "Apache:\n"
            'Header always set Strict-Transport-Security "max-age=31536000; includeSubDomains"\n\n'
            "Cloudflare:\n"
            "SSL/TLS -> Edge Certificates -> HTTP Strict Transport Security (HSTS) -> Enable."
        ),
    },
    {
        "check_id": "header_csp",
        "header": "content-security-policy",
        "display": "Content-Security-Policy",
        "severity": "medium",
        "detail": "The Content-Security-Policy header is missing, increasing exposure to cross-site scripting (XSS).",
        "fix": (
            "Nginx:\n"
            'add_header Content-Security-Policy "default-src \'self\'; object-src \'none\'; frame-ancestors \'self\';" always;\n\n'
            "Apache:\n"
            'Header always set Content-Security-Policy "default-src \'self\'; object-src \'none\'; frame-ancestors \'self\';"\n\n'
            "Cloudflare:\n"
            "Rules -> Transform Rules -> Modify Response Header -> Set static header Content-Security-Policy."
        ),
    },
    {
        "check_id": "header_x_content_type_options",
        "header": "x-content-type-options",
        "display": "X-Content-Type-Options",
        "severity": "low",
        "detail": "The X-Content-Type-Options header is missing, allowing browsers to MIME-sniff responses.",
        "fix": (
            "Nginx:\n"
            'add_header X-Content-Type-Options "nosniff" always;\n\n'
            "Apache:\n"
            'Header always set X-Content-Type-Options "nosniff"\n\n'
            "Cloudflare:\n"
            "Rules -> Transform Rules -> Modify Response Header -> Set X-Content-Type-Options = nosniff."
        ),
    },
    {
        "check_id": "header_x_frame_options",
        "header": "x-frame-options",
        "display": "X-Frame-Options",
        "severity": "medium",
        "detail": "Neither X-Frame-Options nor CSP frame-ancestors is set, leaving the site open to clickjacking.",
        "fix": (
            "Nginx:\n"
            'add_header X-Frame-Options "SAMEORIGIN" always;\n\n'
            "Apache:\n"
            'Header always set X-Frame-Options "SAMEORIGIN"\n\n'
            "Cloudflare:\n"
            "Rules -> Transform Rules -> Modify Response Header -> Set X-Frame-Options = SAMEORIGIN."
        ),
    },
    {
        "check_id": "header_referrer_policy",
        "header": "referrer-policy",
        "display": "Referrer-Policy",
        "severity": "low",
        "detail": "The Referrer-Policy header is missing, which may leak full URLs in Referer headers.",
        "fix": (
            "Nginx:\n"
            'add_header Referrer-Policy "strict-origin-when-cross-origin" always;\n\n'
            "Apache:\n"
            'Header always set Referrer-Policy "strict-origin-when-cross-origin"\n\n'
            "Cloudflare:\n"
            "Rules -> Transform Rules -> Modify Response Header -> Set Referrer-Policy = strict-origin-when-cross-origin."
        ),
    },
]


def check_security_headers(response: SafeResponse | None) -> list[Finding]:
    if response is None:
        return []

    findings: list[Finding] = []
    headers = response.headers
    csp_value = headers.get("content-security-policy", "")
    has_frame_ancestors = "frame-ancestors" in csp_value.lower()

    for spec in _HEADER_SPECS:
        header_name = spec["header"]
        value = headers.get(header_name)

        # X-Frame-Options is satisfied if CSP includes frame-ancestors
        if header_name == "x-frame-options" and not value and has_frame_ancestors:
            findings.append(
                Finding(
                    check_id=spec["check_id"],
                    severity="pass",
                    title="Clickjacking protection is configured",
                    detail="Content-Security-Policy includes frame-ancestors.",
                    fix="No action needed.",
                )
            )
            continue

        if value and value.strip():
            findings.append(
                Finding(
                    check_id=spec["check_id"],
                    severity="pass",
                    title=f"{spec['display']} header is present",
                    detail=f"{spec['display']}: {value.strip()[:120]}",
                    fix="No action needed.",
                )
            )
        else:
            findings.append(
                Finding(
                    check_id=spec["check_id"],
                    severity=spec["severity"],  # type: ignore[arg-type]
                    title=f"Missing {spec['display']} header",
                    detail=spec["detail"],
                    fix=spec["fix"],
                )
            )

    return findings
