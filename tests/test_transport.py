import ssl
from types import SimpleNamespace
from unittest.mock import Mock, patch

import dns.exception
import dns.resolver
import pytest

from sentinel.transport import (
    PinnedHTTPConnection,
    PinnedHTTPSConnection,
    TransportResponse,
    _resolve_addresses,
    request_once,
)


def test_dns_resolver_queries_a_and_aaaa_with_shared_timeout(monkeypatch):
    calls = []

    class FakeResolver:
        def __init__(self, configure=True):
            pass

        def resolve(self, host, record_type, lifetime, search):
            calls.append((host, record_type, lifetime, search))
            if record_type == "A":
                return [SimpleNamespace(address="8.8.8.8")]
            return [SimpleNamespace(address="2001:4860:4860::8888")]

    monkeypatch.setattr("sentinel.transport.dns.resolver.Resolver", FakeResolver)

    result = _resolve_addresses("example.com", timeout=5)

    assert result == ["8.8.8.8", "2001:4860:4860::8888"]
    assert [call[1] for call in calls] == ["A", "AAAA"]
    assert all(call[2] <= 5 for call in calls)
    assert all(call[3] is False for call in calls)


def test_dns_resolver_accepts_no_answer_for_one_record_type(monkeypatch):
    class FakeResolver:
        def __init__(self, configure=True):
            pass

        def resolve(self, host, record_type, lifetime, search):
            if record_type == "A":
                raise dns.resolver.NoAnswer()
            return [SimpleNamespace(address="2001:4860:4860::8888")]

    monkeypatch.setattr("sentinel.transport.dns.resolver.Resolver", FakeResolver)

    assert _resolve_addresses("example.com") == ["2001:4860:4860::8888"]


def test_dns_resolver_fails_closed_on_timeout(monkeypatch):
    class FakeResolver:
        def __init__(self, configure=True):
            pass

        def resolve(self, host, record_type, lifetime, search):
            raise dns.exception.Timeout("DNS timed out")

    monkeypatch.setattr("sentinel.transport.dns.resolver.Resolver", FakeResolver)

    with pytest.raises(ValueError, match="DNS resolution timed out"):
        _resolve_addresses("example.com")


def test_dns_resolver_rejects_empty_a_and_aaaa_answers(monkeypatch):
    class FakeResolver:
        def __init__(self, configure=True):
            pass

        def resolve(self, host, record_type, lifetime, search):
            raise dns.resolver.NoAnswer()

    monkeypatch.setattr("sentinel.transport.dns.resolver.Resolver", FakeResolver)

    with pytest.raises(ValueError, match="returned no IP addresses"):
        _resolve_addresses("example.com")


def test_http_connection_uses_pinned_ip():
    connection = PinnedHTTPConnection(
        "example.com", 80, "8.8.8.8", timeout=8
    )

    with patch("sentinel.transport.socket.create_connection") as connect:
        fake_socket = Mock()
        connect.return_value = fake_socket

        connection.connect()

        connect.assert_called_once_with(
            ("8.8.8.8", 80), timeout=8
        )
        assert connection.sock is fake_socket

    connection.close()


def test_https_uses_original_hostname_for_tls_sni():
    connection = PinnedHTTPSConnection(
        "example.com", 443, "8.8.8.8", timeout=8
    )

    fake_raw_socket = Mock()
    fake_tls_socket = Mock()

    with (
        patch(
            "sentinel.transport.socket.create_connection",
            return_value=fake_raw_socket,
        ) as connect,
        patch.object(
            connection._context,
            "wrap_socket",
            return_value=fake_tls_socket,
        ) as wrap,
    ):
        connection.connect()

        connect.assert_called_once_with(
            ("8.8.8.8", 443), timeout=8
        )
        wrap.assert_called_once_with(
            fake_raw_socket,
            server_hostname="example.com",
        )
        assert connection.sock is fake_tls_socket

    connection.close()


def test_https_certificate_verification_enabled():
    connection = PinnedHTTPSConnection(
        "example.com", 443, "8.8.8.8", timeout=8
    )

    assert connection._context.check_hostname is True
    assert connection._context.verify_mode == ssl.CERT_REQUIRED

    connection.close()


def test_dns_answers_are_validated_before_connection(monkeypatch):
    monkeypatch.setattr(
        "sentinel.transport.authorize_target_host",
        lambda url: "public",
    )
    monkeypatch.setattr(
        "sentinel.transport._resolve_addresses",
        lambda host, timeout: ["8.8.8.8", "192.168.1.10"],
    )

    def reject_mixed_answers(host, addresses):
        raise ValueError("Unauthorized DNS answer")

    monkeypatch.setattr(
        "sentinel.transport.authorize_resolved_ips",
        reject_mixed_answers,
    )

    with patch(
        "sentinel.transport.socket.create_connection"
    ) as connect:
        with pytest.raises(ValueError):
            request_once("https://example.com")

        connect.assert_not_called()


def test_no_dns_answers_rejected(monkeypatch):
    monkeypatch.setattr(
        "sentinel.transport.authorize_target_host",
        lambda url: "public",
    )
    monkeypatch.setattr(
        "sentinel.transport._resolve_addresses",
        lambda host, timeout: [],
    )

    with pytest.raises(ValueError):
        request_once("https://example.com")


def test_unauthorized_host_rejected_before_dns(monkeypatch):
    def reject_host(url):
        raise ValueError("Unauthorized host")

    monkeypatch.setattr(
        "sentinel.transport.authorize_target_host",
        reject_host,
    )

    with patch("sentinel.transport._resolve_addresses") as dns_lookup:
        with pytest.raises(ValueError):
            request_once("https://unauthorized.example")

        dns_lookup.assert_not_called()


def test_host_header_formats_ipv6_correctly():
    from sentinel.transport import _format_host_header

    assert _format_host_header("2001:4860:4860::8888", 443, "https") == (
        "[2001:4860:4860::8888]"
    )


def test_host_header_includes_non_default_port():
    from sentinel.transport import _format_host_header

    assert _format_host_header("example.com", 8443, "https") == (
        "example.com:8443"
    )


def test_host_header_omits_https_default_port():
    from sentinel.transport import _format_host_header

    assert _format_host_header("example.com", 443, "https") == "example.com"


def test_host_header_keeps_http_port_443():
    from sentinel.transport import _format_host_header

    assert _format_host_header("example.com", 443, "http") == (
        "example.com:443"
    )


def test_connection_fallback_only_before_request(monkeypatch):
    monkeypatch.setattr(
        "sentinel.transport.authorize_target_host",
        lambda url: "public",
    )
    monkeypatch.setattr(
        "sentinel.transport.authorize_resolved_ips",
        lambda host, addresses: True,
    )
    monkeypatch.setattr(
        "sentinel.transport._resolve_addresses",
        lambda host, timeout: ["8.8.8.8", "1.1.1.1"],
    )

    connections = []

    class FakeConnection:
        def __init__(self, host, port, pinned_ip, timeout):
            self.pinned_ip = pinned_ip
            self.request_calls = 0
            connections.append(self)

        def connect(self):
            if self.pinned_ip == "8.8.8.8":
                raise OSError("Connection failed")

        def request(self, *args, **kwargs):
            self.request_calls += 1

        def getresponse(self):
            response = Mock()
            response.status = 200
            response.getheaders.return_value = []
            response.headers.get_all.return_value = []
            return response

        def close(self):
            pass

    monkeypatch.setattr(
        "sentinel.transport.PinnedHTTPSConnection",
        FakeConnection,
    )

    response = request_once("https://example.com")

    assert len(connections) == 2
    assert connections[0].request_calls == 0
    assert connections[1].request_calls == 1

    response.close()


def test_request_error_does_not_retry_another_ip(monkeypatch):
    monkeypatch.setattr(
        "sentinel.transport.authorize_target_host",
        lambda url: "public",
    )
    monkeypatch.setattr(
        "sentinel.transport.authorize_resolved_ips",
        lambda host, addresses: True,
    )
    monkeypatch.setattr(
        "sentinel.transport._resolve_addresses",
        lambda host, timeout: ["8.8.8.8", "1.1.1.1"],
    )

    connections = []

    class FakeConnection:
        def __init__(self, host, port, pinned_ip, timeout):
            self.pinned_ip = pinned_ip
            self.request_calls = 0
            connections.append(self)

        def connect(self):
            pass

        def request(self, *args, **kwargs):
            self.request_calls += 1
            raise OSError("Request failed")

        def close(self):
            pass

    monkeypatch.setattr(
        "sentinel.transport.PinnedHTTPSConnection",
        FakeConnection,
    )

    with pytest.raises(OSError, match="Request failed"):
        request_once("https://example.com")

    assert len(connections) == 1
    assert connections[0].request_calls == 1


def test_transport_response_closes_connection_if_response_close_fails():
    response = Mock()
    response.status = 200
    response.getheaders.return_value = []
    response.headers.get_all.return_value = []
    response.close.side_effect = OSError("response close failed")

    connection = Mock()
    wrapped = TransportResponse(response, connection)

    with pytest.raises(OSError, match="response close failed"):
        wrapped.close()

    connection.close.assert_called_once()


def test_transport_response_preserves_multiple_set_cookie_headers():
    response = Mock()
    response.status = 200
    response.getheaders.return_value = [
        ("Content-Type", "text/html"),
        ("Set-Cookie", "session=abc; HttpOnly"),
        ("Set-Cookie", "prefs=one; Secure"),
    ]
    response.headers.get_all.return_value = [
        "session=abc; HttpOnly",
        "prefs=one; Secure",
    ]

    wrapped = TransportResponse(response, Mock())

    assert wrapped.raw.headers.getlist("Set-Cookie") == [
        "session=abc; HttpOnly",
        "prefs=one; Secure",
    ]


def test_transport_response_headers_are_case_insensitive():
    response = Mock()
    response.status = 200
    response.getheaders.return_value = [
        ("content-type", "text/html"),
        ("X-Frame-Options", "DENY"),
        ("strict-transport-security", "max-age=31536000"),
    ]
    response.headers.get_all.return_value = []

    wrapped = TransportResponse(response, Mock())

    assert wrapped.headers["Content-Type"] == "text/html"
    assert wrapped.headers["x-frame-options"] == "DENY"
    assert wrapped.headers.get("Strict-Transport-Security") == "max-age=31536000"
