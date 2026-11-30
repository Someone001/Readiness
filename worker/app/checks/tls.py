import socket
import ssl
from datetime import datetime, timezone
from urllib.parse import urlparse
from app.guards import SafeHttpClient, SafeResponse, UnsafeTargetError, validate_host_ips
from app.models import Finding


def _inspect_tls_cert(hostname: str, resolved_ip: str) -> datetime | None:
    """Connect over TLS to the validated IP with SNI and return certificate notAfter UTC."""
    ctx = ssl.create_default_context()
    with socket.create_connection((resolved_ip, 443), timeout=10.0) as sock:
        with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
            cert = ssock.getpeercert()
            if not cert or "notAfter" not in cert:
                return None
            not_after_str = cert["notAfter"]
            # Format example: 'Dec 31 23:59:59 2026 GMT'
            dt = datetime.strptime(not_after_str, "%b %d %H:%M:%S %Y %Z")
            return dt.replace(tzinfo=timezone.utc)


async def check_tls(
    hostname: str, client: SafeHttpClient
) -> tuple[list[Finding], SafeResponse | None]:
    findings: list[Finding] = []
    homepage_response: SafeResponse | None = None

    # 1. Check HTTPS reachability
    try:
        homepage_response = await client.get(f"https://{hostname}/", follow_redirects=True)
        findings.append(
            Finding(
                check_id="tls_https_reachable",
                severity="pass",
                title="HTTPS is reachable",
                detail=f"https://{hostname}/ responded with status {homepage_response.status_code}.",
                fix="No action needed.",
            )
        )
    except Exception as exc:
        findings.append(
            Finding(
                check_id="tls_https_reachable",
                severity="critical",
                title="HTTPS is not reachable",
                detail=f"Could not connect to https://{hostname}/ ({type(exc).__name__}).",
                fix="Install a valid TLS certificate (for example via Let's Encrypt or Cloudflare) and enable HTTPS on port 443.",
            )
        )

    # 2. Check TLS certificate expiration
    try:
        ips = validate_host_ips(hostname)
        not_after = _inspect_tls_cert(hostname, ips[0])
        if not_after is not None:
            now = datetime.now(timezone.utc)
            days_left = (not_after - now).days
            if days_left < 0:
                findings.append(
                    Finding(
                        check_id="tls_cert_expiry",
                        severity="critical",
                        title="TLS certificate has expired",
                        detail=f"The certificate expired {abs(days_left)} day(s) ago ({not_after.date().isoformat()}).",
                        fix="Renew your TLS certificate immediately and configure automatic renewal (e.g. certbot renew).",
                    )
                )
            elif days_left < 15:
                findings.append(
                    Finding(
                        check_id="tls_cert_expiry",
                        severity="high",
                        title="TLS certificate expires soon",
                        detail=f"The certificate expires in {days_left} day(s) ({not_after.date().isoformat()}).",
                        fix="Renew your TLS certificate and verify that automatic renewal is working.",
                    )
                )
            else:
                findings.append(
                    Finding(
                        check_id="tls_cert_expiry",
                        severity="pass",
                        title="TLS certificate is valid",
                        detail=f"Certificate is valid for {days_left} more day(s) (expires {not_after.date().isoformat()}).",
                        fix="No action needed.",
                    )
                )
    except ssl.SSLCertVerificationError as exc:
        findings.append(
            Finding(
                check_id="tls_cert_expiry",
                severity="critical",
                title="TLS certificate validation failed",
                detail=f"Certificate failed verification: {exc.reason or str(exc)}.",
                fix="Replace the certificate with a valid, trusted certificate matching your domain name.",
            )
        )
    except (UnsafeTargetError, OSError, ssl.SSLError):
        # Already captured by HTTPS reachability if port 443 is unreachable
        pass

    # 3. Check HTTP -> HTTPS redirect
    try:
        http_resp = await client.get(f"http://{hostname}/", follow_redirects=False)
        location = http_resp.headers.get("location", "")
        parsed_loc = urlparse(location)
        if http_resp.status_code in (301, 302, 307, 308) and parsed_loc.scheme == "https":
            findings.append(
                Finding(
                    check_id="tls_http_redirect",
                    severity="pass",
                    title="HTTP redirects to HTTPS",
                    detail=f"http://{hostname}/ redirects to {location} ({http_resp.status_code}).",
                    fix="No action needed.",
                )
            )
        else:
            findings.append(
                Finding(
                    check_id="tls_http_redirect",
                    severity="medium",
                    title="HTTP does not redirect to HTTPS",
                    detail=f"http://{hostname}/ returned status {http_resp.status_code} instead of redirecting to HTTPS.",
                    fix=(
                        "Redirect all HTTP traffic to HTTPS with a 301 status.\n"
                        "Nginx: return 301 https://$host$request_uri;\n"
                        "Apache: Redirect permanent / https://example.com/\n"
                        "Cloudflare: SSL/TLS -> Edge Certificates -> Always Use HTTPS."
                    ),
                )
            )
    except Exception:
        # If port 80 is closed, HTTP is not served in plaintext.
        findings.append(
            Finding(
                check_id="tls_http_redirect",
                severity="pass",
                title="Plaintext HTTP is not exposed",
                detail=f"http://{hostname}/ did not accept plaintext HTTP connections.",
                fix="No action needed.",
            )
        )

    return findings, homepage_response
