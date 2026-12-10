import pytest

from sentinel.config import (
    authorize_target_host,
    authorize_resolved_ips,
)


def test_authorize_configured_public_host(monkeypatch):
    monkeypatch.setenv("SYRAVON_PUBLIC_HOSTS", "example.org")
    monkeypatch.setenv("SYRAVON_INTERNAL_HOSTS", "")
    monkeypatch.setenv("SYRAVON_INTERNAL_CIDRS", "")

    assert authorize_target_host("https://example.org") == "public"


def test_reject_unconfigured_host(monkeypatch):
    monkeypatch.setenv("SYRAVON_PUBLIC_HOSTS", "example.org")
    monkeypatch.setenv("SYRAVON_INTERNAL_HOSTS", "")

    with pytest.raises(ValueError):
        authorize_target_host("https://other.org")


def test_reject_subdomain_mismatch(monkeypatch):
    monkeypatch.setenv("SYRAVON_PUBLIC_HOSTS", "example.org")
    monkeypatch.setenv("SYRAVON_INTERNAL_HOSTS", "")

    with pytest.raises(ValueError):
        authorize_target_host("https://sub.example.org")


def test_reject_public_host_resolving_to_private_ip(monkeypatch):
    monkeypatch.setenv("SYRAVON_PUBLIC_HOSTS", "example.org")

    with pytest.raises(ValueError):
        authorize_resolved_ips("example.org", ["192.168.1.10"])