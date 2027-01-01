import http.client
import ipaddress
import socket
import ssl
import time
from types import SimpleNamespace
from urllib.parse import urlsplit

import dns.exception
import dns.resolver
from requests.structures import CaseInsensitiveDict

from .config import authorize_target_host, authorize_resolved_ips


DNS_TIMEOUT = 5


def _resolve_addresses(host: str, timeout: float = DNS_TIMEOUT) -> list[str]:
    """Resolve A and AAAA records within one shared timeout budget."""
    resolver = dns.resolver.Resolver(configure=True)
    deadline = time.monotonic() + timeout
    addresses = []

    for record_type in ("A", "AAAA"):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise ValueError("Target DNS resolution timed out")

        try:
            answer = resolver.resolve(
                host,
                record_type,
                lifetime=remaining,
                search=False,
            )
        except dns.resolver.NoAnswer:
            continue
        except dns.resolver.NXDOMAIN as exc:
            raise ValueError("Target DNS name does not exist") from exc
        except dns.exception.Timeout as exc:
            raise ValueError("Target DNS resolution timed out") from exc
        except dns.resolver.NoNameservers as exc:
            raise ValueError("Target DNS resolution failed") from exc

        addresses.extend(record.address for record in answer)

    unique_addresses = list(dict.fromkeys(addresses))
    if not unique_addresses:
        raise ValueError("Target hostname returned no IP addresses")

    return unique_addresses


class PinnedHTTPConnection(http.client.HTTPConnection):
    """Connect to a validated IP while preserving the original HTTP host."""

    def __init__(self, host, port, pinned_ip, timeout):
        super().__init__(host, port, timeout=timeout)
        self.pinned_ip = pinned_ip

    def connect(self):
        self.sock = socket.create_connection(
            (self.pinned_ip, self.port),
            timeout=self.timeout,
        )


class PinnedHTTPSConnection(http.client.HTTPSConnection):
    """Pin TCP to an IP while retaining hostname-based TLS verification."""

    def __init__(self, host, port, pinned_ip, timeout):
        context = ssl.create_default_context()
        context.check_hostname = True
        context.verify_mode = ssl.CERT_REQUIRED

        super().__init__(
            host,
            port,
            timeout=timeout,
            context=context,
        )
        self.pinned_ip = pinned_ip

    def connect(self):
        raw_socket = socket.create_connection(
            (self.pinned_ip, self.port),
            timeout=self.timeout,
        )

        try:
            self.sock = self._context.wrap_socket(
                raw_socket,
                server_hostname=self.host,
            )
        except Exception:
            raw_socket.close()
            raise


class TransportResponse:
    """Response wrapper compatible with the scanner."""

    def __init__(self, response, connection):
        self.status_code = response.status
        # HTTP field names are case-insensitive (RFC 9110).
        self.headers = CaseInsensitiveDict(response.getheaders())

        cookies = response.headers.get_all("Set-Cookie") or []

        self.raw = SimpleNamespace(
            headers=SimpleNamespace(
                getlist=lambda name: (
                    cookies if name.lower() == "set-cookie" else []
                )
            )
        )

        self._response = response
        self._connection = connection

    def close(self):
        try:
            self._response.close()
        finally:
            self._connection.close()


def _format_host_header(host: str, port: int, scheme: str) -> str:
    """Format the HTTP Host header, including IPv6 and non-default ports."""

    try:
        ip = ipaddress.ip_address(host)
        host_value = f"[{host}]" if ip.version == 6 else host
    except ValueError:
        host_value = host

    default_port = 443 if scheme == "https" else 80

    if port != default_port:
        return f"{host_value}:{port}"

    return host_value


def request_once(url: str, timeout: int = 8) -> TransportResponse:
    """
    Make one GET request using server-authorized and validated DNS results.

    DNS A/AAAA resolution has a shared bounded timeout. All returned answers
    are validated before connecting. If TCP/TLS connection establishment
    fails, another validated IP may be tried. Once connected, the request is
    sent exactly once and is never retried.
    """

    parsed = urlsplit(url)

    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("Provide a valid HTTP or HTTPS URL")

    if parsed.username or parsed.password:
        raise ValueError("URLs containing credentials are not allowed")

    host = parsed.hostname.lower().rstrip(".")

    # Reject unauthorized hostnames before DNS resolution.
    authorize_target_host(url)

    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError("Invalid target port") from exc

    if port is None:
        port = 443 if parsed.scheme == "https" else 80

    if not 1 <= port <= 65535:
        raise ValueError("Target port is outside the valid range")

    # Resolve A and AAAA once, with one shared DNS timeout budget.
    addresses = _resolve_addresses(host, timeout=DNS_TIMEOUT)

    # Every DNS answer must be authorized before connecting.
    authorize_resolved_ips(host, addresses)

    for address in addresses:
        ipaddress.ip_address(address)

    path = parsed.path or "/"
    if parsed.query:
        path += "?" + parsed.query

    host_header = _format_host_header(host, port, parsed.scheme)

    connection_class = (
        PinnedHTTPSConnection
        if parsed.scheme == "https"
        else PinnedHTTPConnection
    )

    last_error = None

    # Try validated IPs only until TCP/TLS connection succeeds.
    for pinned_ip in addresses:
        connection = connection_class(
            host=host,
            port=port,
            pinned_ip=pinned_ip,
            timeout=timeout,
        )

        try:
            connection.connect()
        except OSError as exc:
            last_error = exc
            connection.close()
            continue

        # Once connected, never retry the GET request on another IP.
        try:
            connection.request(
                "GET",
                path,
                headers={
                    "Host": host_header,
                    "User-Agent": "SyravonSentinel/0.2 (authorized assessment)",
                    "Connection": "close",
                },
            )

            response = connection.getresponse()

            return TransportResponse(response, connection)

        except Exception:
            connection.close()
            raise

    raise RuntimeError(
        f"Unable to connect to any authorized target IP: {last_error}"
    )
