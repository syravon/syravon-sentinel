
import pytest

from sentinel.config import authorize_target_host, authorize_resolved_ips


def test_mixed_public_and_private_dns_answers_rejected(monkeypatch):
    monkeypatch.setenv("SYRAVON_PUBLIC_HOSTS", "example.com")

    with pytest.raises(ValueError):
        authorize_resolved_ips(
            "example.com",
            ["8.8.8.8", "192.168.1.10"],
        )


def test_all_public_dns_answers_accepted(monkeypatch):
    monkeypatch.setenv("SYRAVON_PUBLIC_HOSTS", "example.com")

    assert authorize_resolved_ips(
        "example.com",
        ["8.8.8.8", "1.1.1.1"],
    )


def test_internal_dns_answer_outside_cidr_rejected(monkeypatch):
    monkeypatch.setenv("SYRAVON_INTERNAL_HOSTS", "server.local")
    monkeypatch.setenv("SYRAVON_INTERNAL_CIDRS", "192.168.1.0/24")

    with pytest.raises(ValueError):
        authorize_resolved_ips("server.local", ["10.0.0.10"])


def test_internal_dns_answer_inside_cidr_accepted(monkeypatch):
    monkeypatch.setenv("SYRAVON_INTERNAL_HOSTS", "server.local")
    monkeypatch.setenv("SYRAVON_INTERNAL_CIDRS", "192.168.1.0/24")

    assert authorize_resolved_ips("server.local", ["192.168.1.20"])


def test_empty_dns_answers_rejected(monkeypatch):
    monkeypatch.setenv("SYRAVON_PUBLIC_HOSTS", "example.com")

    with pytest.raises(ValueError):
        authorize_resolved_ips("example.com", [])


def test_unconfigured_hostname_rejected():
    with pytest.raises(ValueError):
        authorize_target_host("https://unauthorized.example")
