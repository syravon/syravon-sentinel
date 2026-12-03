import pytest
from sentinel.scanner import validate_scope
def test_exact_allowlist():
    validate_scope("https://example.org",["example.org"])
def test_reject_non_allowlisted():
    with pytest.raises(ValueError):validate_scope("https://example.org",["other.org"])
def test_reject_subdomain_mismatch():
    with pytest.raises(ValueError):validate_scope("https://sub.example.org",["example.org"])
