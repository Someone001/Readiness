import socket
import pytest
from app.guards import (
    UnsafeTargetError,
    is_allowed_redirect_host,
    is_disallowed_ip,
    validate_host_ips,
)


@pytest.mark.parametrize(
    "ip",
    [
        "127.0.0.1",
        "10.0.0.1",
        "10.255.255.254",
        "192.168.1.1",
        "192.168.0.100",
        "169.254.169.254",
        "::1",
        "172.16.0.1",
        "0.0.0.0",
        "fe80::1",
        "::ffff:127.0.0.1",
    ],
)
def test_disallowed_ips_rejected(ip: str) -> None:
    assert is_disallowed_ip(ip) is True
    with pytest.raises(UnsafeTargetError):
        validate_host_ips(ip)


def test_localhost_rejected() -> None:
    with pytest.raises(UnsafeTargetError):
        validate_host_ips("localhost")
    with pytest.raises(UnsafeTargetError):
        validate_host_ips("sub.localhost")


def test_hostname_resolving_to_private_ip_rejected(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def fake_getaddrinfo(host: str, port: object, **kwargs: object) -> list:
        return [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.5", 0)),
        ]

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)
    with pytest.raises(UnsafeTargetError):
        validate_host_ips("rebind.example.com")


def test_public_ip_allowed(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_getaddrinfo(host: str, port: object, **kwargs: object) -> list:
        return [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0)),
        ]

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)
    assert is_disallowed_ip("93.184.216.34") is False
    assert validate_host_ips("example.com") == ["93.184.216.34"]


def test_redirect_host_validation() -> None:
    assert is_allowed_redirect_host("www.example.com", "example.com") is True
    assert is_allowed_redirect_host("example.com", "www.example.com") is True
    assert is_allowed_redirect_host("evil.com", "example.com") is False
    assert is_allowed_redirect_host("notexample.com", "example.com") is False
