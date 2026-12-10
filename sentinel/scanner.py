import urllib.parse
from datetime import datetime, timezone

from .transport import request_once


HEADERS_TO_CHECK = {
    "Strict-Transport-Security": "Helps enforce HTTPS",
    "Content-Security-Policy": "Restricts permitted content sources",
    "X-Content-Type-Options": "Prevents MIME-type sniffing",
    "Referrer-Policy": "Controls referrer information",
    "Permissions-Policy": "Restricts browser features",
}


def scan(url: str):
    parsed = urllib.parse.urlparse(url)

    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("Provide a valid HTTP or HTTPS URL")

    # Server-side authorization, DNS validation and IP pinning
    # are handled by the transport layer.
    response = request_once(url)

    try:
        findings = []
        headers = {
            key.lower(): value
            for key, value in response.headers.items()
        }
        status_code = response.status_code

        if 300 <= status_code <= 599:
            notice = (
                "Passive checks were skipped because the target returned "
                f"HTTP {status_code}. Response headers and status are "
                "recorded, but security findings cannot be reliably assessed "
                "from a redirect or error response. Manually validate using "
                "an appropriate successful application response."
            )
        else:
            notice = (
                "Passive, single-request checks only. "
                "Findings require manual validation."
            )

            for header, rationale in HEADERS_TO_CHECK.items():
                if header.lower() not in headers:
                    findings.append({
                        "title": f"Missing {header}",
                        "severity": "Low",
                        "evidence": f"Response did not include {header}.",
                        "recommendation": rationale,
                    })

            if parsed.scheme != "https":
                findings.append({
                    "title": "Target URL uses HTTP",
                    "severity": "Medium",
                    "evidence": "The supplied URL uses plaintext HTTP.",
                    "recommendation": (
                        "Use HTTPS and redirect HTTP to HTTPS where appropriate."
                    ),
                })

            # Read individual Set-Cookie headers; do not split on commas.
            cookie_headers = response.raw.headers.getlist("Set-Cookie")

            for cookie in cookie_headers:
                if not cookie.strip():
                    continue

                parts = [part.strip() for part in cookie.split(";")]
                attributes = {
                    part.split("=", 1)[0].strip().lower()
                    for part in parts[1:]
                    if part
                }

                if "secure" not in attributes and parsed.scheme == "https":
                    findings.append({
                        "title": "Cookie missing Secure attribute",
                        "severity": "Low",
                        "evidence": (
                            "A Set-Cookie response appears to omit Secure."
                        ),
                        "recommendation": (
                            "Set Secure on cookies that should only travel "
                            "over HTTPS."
                        ),
                    })

                if "httponly" not in attributes:
                    findings.append({
                        "title": "Cookie missing HttpOnly attribute",
                        "severity": "Low",
                        "evidence": (
                            "Set-Cookie response appears to omit HttpOnly."
                        ),
                        "recommendation": (
                            "Set HttpOnly when client-side scripts do not need "
                            "cookie access."
                        ),
                    })

                if not any(
                    attr.startswith("samesite")
                    for attr in attributes
                ):
                    findings.append({
                        "title": "Cookie missing SameSite attribute",
                        "severity": "Low",
                        "evidence": (
                            "Set-Cookie response appears to omit SameSite."
                        ),
                        "recommendation": "Set an appropriate SameSite policy.",
                    })

        return {
            "tool": "Syravon Sentinel",
            "version": "0.2.0",
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "target": url,
            "host": parsed.hostname,
            "status_code": status_code,
            "response_headers": dict(response.headers),
            "findings": findings,
            "notice": notice,
        }

    finally:
        response.close()
