import pytest

from sentinel.config import (
    authorize_target_host,
    authorize_resolved_ips,
    get_authorized_scope,
)


def test_public_host_authorization(monkeypatch):
    monkeypatch.setenv("SYRAVON_PUBLIC_HOSTS", "example.com")

    assert authorize_target_host("https://example.com") == "public"


def test_unlisted_host_rejected(monkeypatch):
    monkeypatch.setenv("SYRAVON_PUBLIC_HOSTS", "example.com")

    with pytest.raises(ValueError):
        authorize_target_host("https://other.com")


def test_public_host_rejects_private_ip(monkeypatch):
    monkeypatch.setenv("SYRAVON_PUBLIC_HOSTS", "example.com")

    with pytest.raises(ValueError):
        authorize_resolved_ips("example.com", ["192.168.1.10"])


def test_public_host_accepts_public_ip(monkeypatch):
    monkeypatch.setenv("SYRAVON_PUBLIC_HOSTS", "example.com")

    assert authorize_resolved_ips("example.com", ["8.8.8.8"])


def test_internal_host_requires_cidr(monkeypatch):
    monkeypatch.setenv("SYRAVON_INTERNAL_HOSTS", "server.local")
    monkeypatch.setenv("SYRAVON_INTERNAL_CIDRS", "")

    with pytest.raises(ValueError):
        authorize_resolved_ips("server.local", ["192.168.1.10"])


def test_internal_host_accepts_authorized_ip(monkeypatch):
    monkeypatch.setenv("SYRAVON_INTERNAL_HOSTS", "server.local")
    monkeypatch.setenv("SYRAVON_INTERNAL_CIDRS", "192.168.1.0/24")

    assert authorize_target_host("https://server.local") == "internal"
    assert authorize_resolved_ips("server.local", ["192.168.1.10"])


def test_internal_host_rejects_outside_cidr(monkeypatch):
    monkeypatch.setenv("SYRAVON_INTERNAL_HOSTS", "server.local")
    monkeypatch.setenv("SYRAVON_INTERNAL_CIDRS", "192.168.1.0/24")

    with pytest.raises(ValueError):
        authorize_resolved_ips("server.local", ["10.0.0.10"])


def test_internal_host_rejects_loopback(monkeypatch):
    monkeypatch.setenv("SYRAVON_INTERNAL_HOSTS", "server.local")
    monkeypatch.setenv("SYRAVON_INTERNAL_CIDRS", "127.0.0.0/8")

    with pytest.raises(ValueError):
        authorize_resolved_ips("server.local", ["127.0.0.1"])


def test_invalid_cidr_rejected(monkeypatch):
    monkeypatch.setenv("SYRAVON_INTERNAL_CIDRS", "not-a-cidr")

    with pytest.raises(ValueError):
        get_authorized_scope()


def test_empty_dns_result_rejected(monkeypatch):
    monkeypatch.setenv("SYRAVON_PUBLIC_HOSTS", "example.com")

    with pytest.raises(ValueError):
        authorize_resolved_ips("example.com", [])


def test_public_host_rejects_ipv4_mapped_private_ipv6(monkeypatch):
    monkeypatch.setenv("SYRAVON_PUBLIC_HOSTS", "example.com")

    with pytest.raises(ValueError):
        authorize_resolved_ips("example.com", ["::ffff:192.168.1.10"])


def test_public_host_accepts_ipv4_mapped_global_ipv6(monkeypatch):
    monkeypatch.setenv("SYRAVON_PUBLIC_HOSTS", "example.com")

    assert authorize_resolved_ips("example.com", ["::ffff:8.8.8.8"])


def test_internal_host_accepts_ipv4_mapped_ip_inside_cidr(monkeypatch):
    monkeypatch.setenv("SYRAVON_INTERNAL_HOSTS", "server.local")
    monkeypatch.setenv("SYRAVON_INTERNAL_CIDRS", "192.168.1.0/24")

    assert authorize_resolved_ips("server.local", ["::ffff:192.168.1.10"])


def test_internal_host_rejects_ipv4_mapped_ip_outside_cidr(monkeypatch):
    monkeypatch.setenv("SYRAVON_INTERNAL_HOSTS", "server.local")
    monkeypatch.setenv("SYRAVON_INTERNAL_CIDRS", "192.168.1.0/24")

    with pytest.raises(ValueError):
        authorize_resolved_ips("server.local", ["::ffff:10.0.0.10"])


def test_internal_host_rejects_ipv4_mapped_loopback(monkeypatch):
    monkeypatch.setenv("SYRAVON_INTERNAL_HOSTS", "server.local")
    monkeypatch.setenv("SYRAVON_INTERNAL_CIDRS", "127.0.0.0/8")

    with pytest.raises(ValueError):
        authorize_resolved_ips("server.local", ["::ffff:127.0.0.1"])
