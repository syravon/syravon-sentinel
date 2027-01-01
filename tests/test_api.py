
from unittest.mock import Mock

from sentinel import api


def test_scan_request_accepts_url_only():
    request = api.ScanRequest(url="https://example.com")

    assert request.url == "https://example.com"
    assert not hasattr(request, "allow_hosts")


def test_run_assessment_uses_server_side_scan(monkeypatch):
    url = "https://example.com"

    report = {
        "target": url,
        "findings": [{"title": "Missing CSP"}],
    }

    scan_mock = Mock(return_value=report)
    normalize_mock = Mock(return_value=[{"title": "Missing CSP"}])
    save_mock = Mock(return_value=17)

    monkeypatch.setattr(api, "scan", scan_mock)
    monkeypatch.setattr(api, "normalize_findings", normalize_mock)
    monkeypatch.setattr(api, "save_scan", save_mock)

    result = api.run_assessment(url)

    scan_mock.assert_called_once_with(url)
    normalize_mock.assert_called_once()
    save_mock.assert_called_once()

    assert result["scan_id"] == 17
    assert result["version"] == "0.2.0"


def test_scan_endpoint_uses_url_only(monkeypatch):
    url = "https://example.com"
    expected = {"target": url, "scan_id": 18}

    run_mock = Mock(return_value=expected)
    monkeypatch.setattr(api, "run_assessment", run_mock)

    result = api.scan_endpoint(api.ScanRequest(url=url))

    run_mock.assert_called_once_with(url)
    assert result == expected


def test_ai_summary_endpoint_uses_url_only(monkeypatch):
    url = "https://example.com"
    report = {"target": url, "scan_id": 19}
    summary = "Assessment summary"

    run_mock = Mock(return_value=report)
    summary_mock = Mock(return_value=summary)

    monkeypatch.setattr(api, "run_assessment", run_mock)
    monkeypatch.setattr(api, "summarize", summary_mock)

    result = api.ai_summary(api.ScanRequest(url=url))

    run_mock.assert_called_once_with(url)
    summary_mock.assert_called_once_with(report)

    assert result == {
        "report": report,
        "summary": summary,
    }
