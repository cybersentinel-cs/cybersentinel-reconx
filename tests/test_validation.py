import pytest

from cybersentinel_reconx.validation import normalize_domain


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("Example.COM", "example.com"),
        ("  example.com. ", "example.com"),
        ("sub.example.co.uk", "sub.example.co.uk"),
        ("münich.example", "xn--mnich-kva.example"),
    ],
)
def test_normalize_domain(value, expected):
    assert normalize_domain(value) == expected


@pytest.mark.parametrize(
    "value",
    ["", "localhost", "127.0.0.1", "https://example.com", "user@example.com",
     "example.com/path", "-bad.example", "bad-.example", "a..example"],
)
def test_reject_invalid_domains(value):
    with pytest.raises(ValueError):
        normalize_domain(value)
