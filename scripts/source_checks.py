"""Validate upstream files before merging them with local rules."""
from __future__ import annotations

import os
import re
import sys
from ipaddress import ip_network

HOST = re.compile(r"[\w-]+(?:\.[\w-]+)*\.?")
COUNT = re.compile(r"^#\s*(?:TOTAL|Size|规则数量):\s*(\d+)\s*$", re.MULTILINE)


def warn(message: str) -> None:
    print(f"::warning::{message}", file=sys.stderr)
    if summary := os.getenv("GITHUB_STEP_SUMMARY"):
        with open(summary, "a", encoding="utf-8") as out:
            print(f"- {message}", file=out)


def validate(text: str, source: str, *, domain_set=False, require_ip=False) -> str:
    text = text.lstrip("\ufeff")
    count = 0
    has_ip = False
    for number, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith(("#", "//", ";")):
            continue
        count += 1
        if domain_set:
            valid = HOST.fullmatch(line.removeprefix(".")) and "." in line
        else:
            kind, _, rest = line.partition(",")
            kind = kind.strip().upper()
            value = rest.split(",", 1)[0].strip()
            valid = bool(value) and re.fullmatch("[A-Z][A-Z0-9-]*", kind)
            if kind in ("DOMAIN", "DOMAIN-SUFFIX"):
                valid = HOST.fullmatch(value.removeprefix("."))
            elif kind in ("IP-CIDR", "IP-CIDR6"):
                valid = ip_network(value, strict=False).version == (6 if kind == "IP-CIDR6" else 4)
                has_ip = True
            elif kind == "IP-ASN":
                valid = value.isdecimal()
                has_ip = True
        if not valid:
            raise ValueError(f"{source}: invalid rule at line {number}")
    declared = COUNT.search(text)
    if not count or (declared and count != int(declared[1])):
        raise ValueError(f"{source}: empty or incomplete list ({count} rules)")
    if require_ip and not has_ip:
        raise ValueError(f"{source}: no IP rules")
    return text
