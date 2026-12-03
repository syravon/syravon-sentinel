from uuid import uuid4, uuid5, NAMESPACE_URL


SEVERITY_LEVELS = {
    "critical": 5,
    "high": 4,
    "medium": 3,
    "low": 2,
    "info": 1,
}


def normalize_finding(raw, target):
    title = str(raw.get("title", "Untitled finding"))
    evidence = str(raw.get("evidence", "No evidence supplied"))
    recommendation = str(raw.get("recommendation", "Manual review required"))
    severity = str(raw.get("severity", "Info")).lower()

    if severity not in SEVERITY_LEVELS:
        severity = "info"

    fingerprint = str(uuid5(
        NAMESPACE_URL,
        f"{target}|{title}|{evidence}"
    ))

    return {
        "id": str(uuid4()),
        "fingerprint": fingerprint,
        "title": title,
        "severity": severity.capitalize(),
        "evidence": evidence,
        "recommendation": recommendation,
        "verification_status": "Unverified",
        "confidence": "Low",
        "source": "Automated passive check",
    }


def normalize_findings(raw_findings, target):
    return [
        normalize_finding(item, target)
        for item in raw_findings
    ]
