import httpx
from app.checks.headers import check_security_headers
from app.guards import SafeResponse


def _make_response(headers: dict[str, str]) -> SafeResponse:
    return SafeResponse(
        url="https://example.com/",
        status_code=200,
        headers=httpx.Headers(headers),
        body=b"<html></html>",
    )


def test_missing_all_security_headers() -> None:
    resp = _make_response({})
    findings = check_security_headers(resp)
    assert len(findings) == 5
    assert all(f.severity != "pass" for f in findings)
    for finding in findings:
        assert "Nginx:" in finding.fix
        assert "Apache:" in finding.fix
        assert "Cloudflare:" in finding.fix


def test_all_security_headers_present() -> None:
    resp = _make_response(
        {
            "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
            "Content-Security-Policy": "default-src 'self'",
            "X-Content-Type-Options": "nosniff",
            "X-Frame-Options": "SAMEORIGIN",
            "Referrer-Policy": "strict-origin-when-cross-origin",
        }
    )
    findings = check_security_headers(resp)
    assert len(findings) == 5
    assert all(f.severity == "pass" for f in findings)


def test_csp_frame_ancestors_satisfies_x_frame_options() -> None:
    resp = _make_response(
        {
            "Strict-Transport-Security": "max-age=31536000",
            "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "no-referrer",
        }
    )
    findings = check_security_headers(resp)
    assert len(findings) == 5
    assert all(f.severity == "pass" for f in findings)
