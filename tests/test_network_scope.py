
import ipaddress
import pytest


def test_public_ipv4_classification():
    ip = ipaddress.ip_address("8.8.8.8")
    assert ip.is_global


def test_private_ipv4_classification():
    ip = ipaddress.ip_address("192.168.1.10")
    assert ip.is_private


def test_private_ipv4_10_range():
    ip = ipaddress.ip_address("10.0.0.10")
    assert ip.is_private


def test_private_ipv4_172_range():
    ip = ipaddress.ip_address("172.16.0.10")
    assert ip.is_private


def test_loopback_ipv4_classification():
    ip = ipaddress.ip_address("127.0.0.1")
    assert ip.is_loopback


def test_link_local_ipv4_classification():
    ip = ipaddress.ip_address("169.254.1.10")
    assert ip.is_link_local


def test_multicast_ipv4_classification():
    ip = ipaddress.ip_address("224.0.0.1")
    assert ip.is_multicast


def test_loopback_ipv6_classification():
    ip = ipaddress.ip_address("::1")
    assert ip.is_loopback


def test_link_local_ipv6_classification():
    ip = ipaddress.ip_address("fe80::1")
    assert ip.is_link_local


def test_private_ipv6_classification():
    ip = ipaddress.ip_address("fd00::10")
    assert ip.is_private
