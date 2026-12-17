"""Combine Surge lists without discarding distinct overlapping rules."""
from __future__ import annotations

import re


def synlence_url(category: str) -> str:
    return f"https://raw.githubusercontent.com/SynlenceLab/SynlenceRule/main/Rules/Surge/{category}/{category}.list"


def parse_source(text: str) -> list[str]:
    rules = []
    for raw in text.lstrip("\ufeff").splitlines():
        line = raw.strip()
        if not line or line.startswith(("#", ";", "//")):
            continue
        kind, sep, value = line.partition(",")
        if not sep or not value.strip() or not kind.strip().replace("-", "").isalnum():
            raise ValueError(f"Malformed Surge rule: {line!r}")
        kind = kind.strip().upper()
        value = value.strip()
        if kind in {"DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD", "DOMAIN-WILDCARD"}:
            value = value.lower()
        if kind in {"IP-CIDR", "IP-CIDR6", "IP-ASN"}:
            parts = [part.strip() for part in value.split(",")]
            if "no-resolve" not in [part.lower() for part in parts]:
                parts.append("no-resolve")
            value = ",".join(parts)
        rules.append(f"{kind},{value}")
    if not rules:
        raise ValueError("Empty Surge source")
    return rules


def merge_rules(*sources: str) -> list[str]:
    # Keep the first occurrence. Overlap is not equality.
    return list(dict.fromkeys(rule for text in sources for rule in parse_source(text)))


def _digit_range(match: re.Match) -> str:
    digit, low, high = match.groups()
    if int(low) > int(high):
        raise ValueError(f"Invalid repetition: {match[0]}")
    return "(?:" + digit * int(low) + (digit + "?") * (int(high) - int(low)) + ")"


def supplement(base: list[str], *downloads: str) -> list[str]:
    merged = dict.fromkeys(base)
    for text in downloads:
        rules = parse_source(text)
        total = re.search(r"(?m)^# TOTAL:[ \t]*(\d+)", text)
        if total and int(total[1]) != len(rules):
            raise ValueError(f"Expected {total[1]} rules, received {len(rules)}")
        for rule in rules:
            # Surge treats the comma in this LAN hostname quantifier as a field
            # separator. Limit the remainder of the label to 62 characters.
            if rule.startswith("URL-REGEX,^https?://[a-z]("):
                rule = rule.replace("[a-z0-9-]{0,61}[a-z0-9]", "(?![a-z0-9-]{63})[a-z0-9-]*[a-z0-9]")
            # Expand short digit ranges in Geolocation without CSV commas.
            if rule.startswith("URL-REGEX,") and rule.count(",") > 1:
                rule = re.sub(r"(\[\d-\d\])\{(\d),(\d)\}", _digit_range, rule)
            merged[rule] = None
    return list(merged)
