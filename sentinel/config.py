import ipaddress
import os
from pathlib import Path
from urllib.parse import urlparse

from dotenv import load_dotenv


# Load the project's .env file explicitly.
PROJECT_ROOT = Path(__file__).resolve().parent.parent
ENV_FILE = PROJECT_ROOT / ".env"

load_dotenv(dotenv_path=ENV_FILE, override=False)


def _csv_env(name: str) -> set[str]:
    """Read a comma-separated environment variable."""
    value = os.getenv(name, "")
    return {
        item.strip().lower().rstrip(".")
        for item in value.split(",")
        if item.strip()
    }


def _load_internal_networks():
    """Load explicitly authorized internal IPv4/IPv6 CIDR ranges."""
    value = os.getenv("SYRAVON_INTERNAL_CIDRS", "")
    networks = []

    for item in value.split(","):
        item = item.strip()
        if not item:
            continue

        try:
            network = ipaddress.ip_network(item, strict=False)
        except ValueError as exc:
            raise ValueError(
                f"Invalid internal CIDR configuration: {item}"
            ) from exc

        networks.append(network)

    return networks


def _normalize_ip(address: str):
    """Parse an IP and normalize IPv4-mapped IPv6 to its IPv4 address."""
    ip = ipaddress.ip_address(address)

    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return ip.ipv4_mapped

    return ip


def get_authorized_scope():
    """Return server-side authorized hosts and internal networks."""
    return {
        "public_hosts": _csv_env("SYRAVON_PUBLIC_HOSTS"),
        "internal_hosts": _csv_env("SYRAVON_INTERNAL_HOSTS"),
        "internal_networks": _load_internal_networks(),
    }


def authorize_target_host(url: str):
    """Authorize a URL using server-side host configuration."""
    parsed = urlparse(url)

    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("Provide a valid HTTP or HTTPS URL")

    if parsed.username or parsed.password:
        raise ValueError("URLs containing credentials are not allowed")

    host = parsed.hostname.lower().rstrip(".")

    scope = get_authorized_scope()

    if host in scope["public_hosts"]:
        return "public"

    if host in scope["internal_hosts"]:
        if not scope["internal_networks"]:
            raise ValueError(
                "Internal hosts are configured without authorized CIDR ranges"
            )
        return "internal"

    raise ValueError(
        f"Target host {host!r} is not authorized by server configuration"
    )


def authorize_resolved_ips(host: str, addresses: list[str]):
    """Validate every resolved IP against the authorized server-side scope."""
    scope = get_authorized_scope()
    host = host.lower().rstrip(".")

    if not addresses:
        raise ValueError("Target hostname did not resolve to any IP address")

    if host in scope["public_hosts"]:
        for address in addresses:
            ip = _normalize_ip(address)

            if not ip.is_global:
                raise ValueError(
                    f"Public target resolved to a non-public IP: {ip}"
                )

        return True

    if host in scope["internal_hosts"]:
        networks = scope["internal_networks"]

        if not networks:
            raise ValueError("No internal CIDR ranges are authorized")

        for address in addresses:
            ip = _normalize_ip(address)

            if (
                ip.is_loopback
                or ip.is_link_local
                or ip.is_multicast
                or ip.is_unspecified
                or ip.is_reserved
                or not ip.is_private
            ):
                raise ValueError(
                    f"Internal target resolved to a disallowed IP: {ip}"
                )

            if not any(
                ip.version == network.version and ip in network
                for network in networks
            ):
                raise ValueError(
                    f"Internal IP is outside authorized CIDR ranges: {ip}"
                )

        return True

    raise ValueError(f"Target host {host!r} is not authorized")
