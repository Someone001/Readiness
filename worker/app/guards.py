import ipaddress
import socket
from dataclasses import dataclass, field
from urllib.parse import urljoin, urlparse
import httpx

USER_AGENT = "ReadinessScanner/1.0 (+ownership-verified scan)"
TIMEOUT_SECONDS = 10.0
MAX_REDIRECTS = 3
MAX_BODY_BYTES = 200 * 1024  # 200 KB
MAX_REQUESTS_PER_SCAN = 10

_TWO_LABEL_SUFFIXES = frozenset(
    {
        "co.uk",
        "org.uk",
        "ac.uk",
        "gov.uk",
        "com.au",
        "net.au",
        "org.au",
        "co.nz",
        "co.jp",
        "ne.jp",
        "or.jp",
        "com.br",
        "com.mx",
        "co.in",
        "org.in",
        "co.za",
        "com.sg",
        "com.hk",
        "com.tw",
    }
)


class UnsafeTargetError(Exception):
    """Raised when a target host or resolved IP is disallowed."""


class RequestBudgetExceeded(Exception):
    """Raised when the scan exceeds the maximum allowed HTTP requests."""


def is_disallowed_ip(ip_str: str) -> bool:
    """Return True if the IP is private, loopback, link-local, reserved, multicast, or unspecified."""
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return True

    if _check_ip_obj(ip):
        return True

    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        if _check_ip_obj(ip.ipv4_mapped):
            return True

    return False


def _check_ip_obj(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_reserved
        or ip.is_multicast
        or ip.is_unspecified
    )


def validate_host_ips(hostname: str) -> list[str]:
    """Resolve hostname and ensure no resolved IP is private/loopback/reserved/etc."""
    host = hostname.strip().lower().rstrip(".")
    if not host or host == "localhost" or host.endswith(".localhost"):
        raise UnsafeTargetError("Localhost targets are not allowed.")

    # Reject raw IP literals immediately if disallowed (or at all, though checking IP suffices)
    try:
        ipaddress.ip_address(host)
        if is_disallowed_ip(host):
            raise UnsafeTargetError(f"Disallowed IP address: {host}")
        return [host]
    except ValueError:
        pass

    try:
        addr_info = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise UnsafeTargetError(f"DNS resolution failed for {host}") from exc

    resolved_ips: list[str] = []
    for entry in addr_info:
        sockaddr = entry[4]
        ip_str = sockaddr[0]
        # Strip IPv6 scope id if present
        if "%" in ip_str:
            ip_str = ip_str.split("%", 1)[0]
        if is_disallowed_ip(ip_str):
            raise UnsafeTargetError(f"Resolved to disallowed IP: {ip_str}")
        if ip_str not in resolved_ips:
            resolved_ips.append(ip_str)

    if not resolved_ips:
        raise UnsafeTargetError(f"No IP addresses resolved for {host}")

    return resolved_ips


def registered_domain(hostname: str) -> str:
    """Return the approximate registered domain (eTLD+1) for redirect comparison."""
    host = hostname.strip().lower().rstrip(".")
    parts = host.split(".")
    if len(parts) <= 2:
        return host
    last_two = ".".join(parts[-2:])
    if last_two in _TWO_LABEL_SUFFIXES and len(parts) >= 3:
        return ".".join(parts[-3:])
    return last_two


def is_allowed_redirect_host(candidate_host: str, base_host: str) -> bool:
    """Only allow redirects to the same registered domain or its subdomains."""
    candidate = candidate_host.strip().lower().rstrip(".")
    base = base_host.strip().lower().rstrip(".")
    if not candidate or not base:
        return False
    base_reg = registered_domain(base)
    return candidate == base_reg or candidate.endswith("." + base_reg)


@dataclass
class SafeResponse:
    url: str
    status_code: int
    headers: httpx.Headers
    body: bytes
    redirect_urls: list[str] = field(default_factory=list)

    @property
    def text(self) -> str:
        return self.body.decode("utf-8", errors="replace")


class SafeHttpClient:
    """HTTP client enforcing SSRF IP checks, redirect bounds, 200KB cap, and 10-request budget."""

    def __init__(
        self,
        base_hostname: str,
        max_requests: int = MAX_REQUESTS_PER_SCAN,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self.base_hostname = base_hostname.strip().lower().rstrip(".")
        self.max_requests = max_requests
        self.requests_made = 0
        self._client = httpx.AsyncClient(
            timeout=TIMEOUT_SECONDS,
            follow_redirects=False,
            headers={"User-Agent": USER_AGENT},
            transport=transport,
        )

    async def __aenter__(self) -> "SafeHttpClient":
        return self

    async def __aexit__(self, *args: object) -> None:
        await self._client.aclose()

    async def get(self, url: str, follow_redirects: bool = True) -> SafeResponse:
        current_url = url
        redirect_urls: list[str] = []

        for hop in range(MAX_REDIRECTS + 1):
            if self.requests_made >= self.max_requests:
                raise RequestBudgetExceeded(
                    f"Exceeded max {self.max_requests} HTTP requests per scan."
                )

            parsed = urlparse(current_url)
            if parsed.scheme not in ("http", "https") or not parsed.hostname:
                raise UnsafeTargetError(f"Invalid URL scheme or host: {current_url}")

            host = parsed.hostname.lower().rstrip(".")
            if not is_allowed_redirect_host(host, self.base_hostname):
                raise UnsafeTargetError(
                    f"Redirect target {host} is outside {self.base_hostname}"
                )

            validate_host_ips(host)

            self.requests_made += 1
            async with self._client.stream("GET", current_url) as resp:
                chunks: list[bytes] = []
                total = 0
                async for chunk in resp.aiter_bytes():
                    remaining = MAX_BODY_BYTES - total
                    if remaining <= 0:
                        break
                    chunks.append(chunk[:remaining])
                    total += min(len(chunk), remaining)
                    if total >= MAX_BODY_BYTES:
                        break
                body = b"".join(chunks)
                status_code = resp.status_code
                headers = resp.headers

            if follow_redirects and status_code in (301, 302, 303, 307, 308):
                location = headers.get("location")
                if not location:
                    return SafeResponse(
                        url=current_url,
                        status_code=status_code,
                        headers=headers,
                        body=body,
                        redirect_urls=redirect_urls,
                    )
                if hop >= MAX_REDIRECTS:
                    raise UnsafeTargetError("Exceeded maximum redirect hops (3).")
                redirect_urls.append(current_url)
                current_url = urljoin(current_url, location)
                continue

            return SafeResponse(
                url=current_url,
                status_code=status_code,
                headers=headers,
                body=body,
                redirect_urls=redirect_urls,
            )

        raise UnsafeTargetError("Exceeded maximum redirect hops (3).")
