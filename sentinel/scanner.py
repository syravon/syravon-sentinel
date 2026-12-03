import socket, ssl, urllib.parse, requests
from datetime import datetime, timezone

HEADERS_TO_CHECK = {
    "Strict-Transport-Security": "Helps enforce HTTPS",
    "Content-Security-Policy": "Restricts permitted content sources",
    "X-Content-Type-Options": "Helps prevent MIME sniffing",
    "X-Frame-Options": "Helps mitigate framing/clickjacking",
    "Referrer-Policy": "Controls referrer information",
    "Permissions-Policy": "Restricts browser features",
}

def validate_scope(url: str, allow_hosts: list[str]):
    parsed=urllib.parse.urlparse(url)
    if parsed.scheme not in ("http","https") or not parsed.hostname:
        raise ValueError("Provide a valid http:// or https:// URL")
    host=parsed.hostname.lower().rstrip(".")
    allowed={h.lower().rstrip(".") for h in allow_hosts}
    if host not in allowed:
        raise ValueError(f"Host {host!r} is not explicitly allowlisted")
    return parsed

def scan(url: str, allow_hosts: list[str]):
    parsed=validate_scope(url, allow_hosts)
    findings=[]
    # One direct request only; no crawling or payload injection.
    response=requests.get(url, timeout=8, allow_redirects=False,
                         headers={"User-Agent":"SyravonSentinel/0.1 (authorized assessment)"})
    headers={k.lower():v for k,v in response.headers.items()}
    for header, rationale in HEADERS_TO_CHECK.items():
        if header.lower() not in headers:
            findings.append({"title":f"Missing {header}","severity":"Low",
                             "evidence":f"Response did not include {header}.",
                             "recommendation":rationale})
    if parsed.scheme != "https":
        findings.append({"title":"Target URL uses HTTP","severity":"Medium",
                         "evidence":"The supplied URL uses plaintext HTTP.",
                         "recommendation":"Use HTTPS and redirect HTTP to HTTPS where appropriate."})
    for cookie in response.headers.get("Set-Cookie","").split(","):
        if cookie.strip():
            c=cookie.lower()
            if "secure" not in c and parsed.scheme=="https":
                findings.append({"title":"Cookie missing Secure attribute","severity":"Low",
                                "evidence":"A Set-Cookie response appears to omit Secure.",
                                "recommendation":"Set Secure on cookies that should only travel over HTTPS."})
            if "httponly" not in c:
                findings.append({"title":"Cookie missing HttpOnly attribute","severity":"Low",
                                "evidence":"A Set-Cookie response appears to omit HttpOnly.",
                                "recommendation":"Set HttpOnly when client-side scripts do not need cookie access."})
            if "samesite" not in c:
                findings.append({"title":"Cookie missing SameSite attribute","severity":"Low",
                                "evidence":"A Set-Cookie response appears to omit SameSite.",
                                "recommendation":"Set an appropriate SameSite policy."})
    return {
        "tool":"Syravon Sentinel","version":"0.1.0",
        "timestamp":datetime.now(timezone.utc).isoformat(),
        "target":url,"host":parsed.hostname,"status_code":response.status_code,
        "response_headers":dict(response.headers),
        "findings":findings,
        "notice":"Passive, single-request checks only. Findings require manual validation."
    }
