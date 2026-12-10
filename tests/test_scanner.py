from unittest.mock import Mock, patch

import pytest
from urllib3._collections import HTTPHeaderDict

from sentinel.scanner import scan


def make_response(status_code=200):
    raw_headers = HTTPHeaderDict()
    raw_headers.add("Set-Cookie", "session=abc; HttpOnly")
    raw_headers.add(
        "Set-Cookie",
        "prefs=one,two; Secure; HttpOnly; SameSite=Lax",
    )

    response = Mock()
    response.status_code = status_code
    response.headers = {
        "Content-Type": "text/html",
        "Strict-Transport-Security": "max-age=31536000",
    }
    response.raw.headers = raw_headers
    return response


def test_scan_handles_multiple_set_cookie_headers():
    response = make_response()

    with patch(
        "sentinel.scanner.request_once",
        return_value=response,
    ) as request:
        report = scan("https://example.com")

    request.assert_called_once_with("https://example.com")

    titles = [finding["title"] for finding in report["findings"]]

    assert "Cookie missing HttpOnly attribute" not in titles
    assert "Cookie missing Secure attribute" in titles
    assert "Cookie missing SameSite attribute" in titles
    assert report["version"] == "0.2.0"


def test_scan_does_not_misread_cookie_value_as_secure_attribute():
    raw_headers = HTTPHeaderDict()
    raw_headers.add(
        "Set-Cookie",
        "token=secure; HttpOnly; SameSite=Lax",
    )

    response = Mock()
    response.status_code = 200
    response.headers = {"Content-Type": "text/html"}
    response.raw.headers = raw_headers

    with patch(
        "sentinel.scanner.request_once",
        return_value=response,
    ):
        report = scan("https://example.com")

    titles = [finding["title"] for finding in report["findings"]]

    assert "Cookie missing Secure attribute" in titles
    assert "Cookie missing HttpOnly attribute" not in titles
    assert "Cookie missing SameSite attribute" not in titles


@pytest.mark.parametrize("status_code", [301, 302, 404, 500])
def test_scan_skips_security_findings_for_redirect_and_error_responses(
    status_code,
):
    response = make_response(status_code=status_code)

    with patch(
        "sentinel.scanner.request_once",
        return_value=response,
    ):
        report = scan("https://example.com")

    assert report["status_code"] == status_code
    assert report["response_headers"] == response.headers
    assert report["findings"] == []
    assert f"HTTP {status_code}" in report["notice"]
    assert "skipped" in report["notice"].lower()
    response.close.assert_called_once()


def test_scan_closes_transport_response():
    response = make_response()

    with patch(
        "sentinel.scanner.request_once",
        return_value=response,
    ):
        scan("https://example.com")

    response.close.assert_called_once()
