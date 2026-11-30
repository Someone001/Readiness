import asyncio
import httpx
import pytest
from app.checks.exposed_files import check_exposed_files
from app.guards import SafeHttpClient


def _mock_validate_host(monkeypatch: pytest.MonkeyPatch) -> None:
    import app.guards as guards

    monkeypatch.setattr(guards, "validate_host_ips", lambda host: ["93.184.216.34"])


def test_soft_404_prevents_false_positives(monkeypatch: pytest.MonkeyPatch) -> None:
    _mock_validate_host(monkeypatch)
    catch_all_html = b"<!doctype html><html><body>Not found on this site</body></html>"

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            headers={"content-type": "text/html"},
            content=catch_all_html,
        )

    transport = httpx.MockTransport(handler)

    async def run() -> list:
        async with SafeHttpClient("example.com", transport=transport) as client:
            return await check_exposed_files("example.com", client)

    findings = asyncio.run(run())
    assert len(findings) == 1
    assert findings[0].severity == "pass"
    assert findings[0].check_id == "exposed_files_none"


def test_real_exposed_files_detected(monkeypatch: pytest.MonkeyPatch) -> None:
    _mock_validate_host(monkeypatch)

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/.git/HEAD":
            return httpx.Response(200, content=b"ref: refs/heads/main\n")
        if path == "/.env":
            return httpx.Response(
                200,
                headers={"content-type": "text/plain"},
                content=b"DATABASE_URL=postgres://user:pass@host/db\nSECRET=123\n",
            )
        if path == "/backup.zip":
            return httpx.Response(200, content=b"PK\x03\x04fakezipcontent")
        if path == "/phpinfo.php":
            return httpx.Response(200, content=b"<html><body>phpinfo()</body></html>")
        return httpx.Response(404, content=b"Not Found")

    transport = httpx.MockTransport(handler)

    async def run() -> list:
        async with SafeHttpClient("example.com", transport=transport) as client:
            return await check_exposed_files("example.com", client)

    findings = asyncio.run(run())
    assert len(findings) == 4
    assert all(f.severity == "critical" for f in findings)
    assert {f.check_id for f in findings} == {
        "exposed_git_head",
        "exposed_env_file",
        "exposed_backup_zip",
        "exposed_phpinfo",
    }


def test_html_with_key_value_not_flagged_as_env(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _mock_validate_host(monkeypatch)

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/.env":
            return httpx.Response(
                200,
                headers={"content-type": "text/html"},
                content=b"<html><body>FOO=bar</body></html>",
            )
        return httpx.Response(404, content=b"Not Found")

    transport = httpx.MockTransport(handler)

    async def run() -> list:
        async with SafeHttpClient("example.com", transport=transport) as client:
            return await check_exposed_files("example.com", client)

    findings = asyncio.run(run())
    assert len(findings) == 1
    assert findings[0].severity == "pass"
