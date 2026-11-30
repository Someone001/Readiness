from app.checks.cookies import check_cookies
from app.checks.email_auth import check_email_auth
from app.checks.exposed_files import check_exposed_files
from app.checks.headers import check_security_headers
from app.checks.tls import check_tls
from app.guards import SafeHttpClient, validate_host_ips
from app.models import Finding
from app.scoring import compute_score


async def run_scan(hostname: str) -> tuple[list[Finding], int]:
    """Run all passive security checks for a verified hostname and compute its score."""
    validate_host_ips(hostname)

    findings: list[Finding] = []
    async with SafeHttpClient(hostname) as client:
        tls_findings, homepage_response = await check_tls(hostname, client)
        findings.extend(tls_findings)
        findings.extend(check_security_headers(homepage_response))
        findings.extend(check_cookies(homepage_response))
        findings.extend(check_email_auth(hostname))
        findings.extend(await check_exposed_files(hostname, client))

    score = compute_score(findings)
    return findings, score
