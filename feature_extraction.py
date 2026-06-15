import re
from urllib.parse import urlparse


SUSPICIOUS_WORDS = [
    "login", "verify", "update", "secure", "account", "bank",
    "signin", "confirm", "password", "free", "bonus", "urgent"
]


def has_ip_address(hostname: str) -> int:
    """
    Return 1 if the hostname looks like an IPv4 address, else 0.
    """
    if not hostname:
        return 0

    pattern = r"^(\d{1,3}\.){3}\d{1,3}$"
    return int(bool(re.match(pattern, hostname)))


def count_subdomains(hostname: str) -> int:
    """
    Approximate subdomain count from hostname.
    """
    if not hostname:
        return 0

    parts = hostname.split(".")
    if len(parts) <= 2:
        return 0

    return len(parts) - 2


def extract_features(url: str) -> dict:
    """
    Extract safe URL-text features.
    This function does not visit or request the website.
    """
    parsed = urlparse(url)
    hostname = parsed.netloc.lower()
    path = parsed.path.lower()
    full_url = url.lower()

    digit_count = sum(char.isdigit() for char in url)
    letter_count = sum(char.isalpha() for char in url)
    special_char_count = sum(not char.isalnum() for char in url)

    features = {
        "url_length": len(url),
        "hostname_length": len(hostname),
        "path_length": len(path),
        "dot_count": url.count("."),
        "hyphen_count": url.count("-"),
        "at_symbol_count": url.count("@"),
        "question_mark_count": url.count("?"),
        "ampersand_count": url.count("&"),
        "equal_sign_count": url.count("="),
        "slash_count": url.count("/"),
        "digit_count": digit_count,
        "letter_count": letter_count,
        "special_char_count": special_char_count,
        "has_ip_address": has_ip_address(hostname),
        "uses_https": int(parsed.scheme == "https"),
        "subdomain_count": count_subdomains(hostname),
        "suspicious_word_count": sum(word in full_url for word in SUSPICIOUS_WORDS),
    }

    return features


def build_feature_dataframe(urls):
    """
    Convert a list/series of URLs into a pandas DataFrame of features.
    """
    import pandas as pd

    feature_rows = [extract_features(str(url)) for url in urls]
    return pd.DataFrame(feature_rows)
