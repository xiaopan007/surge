#!/usr/bin/env python3
"""Merge each service's existing sources with the complete Synlence category."""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from rule_merge import parse_source, supplement, synlence_url
from generate_global_surge_rules import (
    IP_RULE_PREFIXES,
    fetch_text,
    parse_rules,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
BLACKMATRIX_DIR = REPO_ROOT / "sources" / "blackmatrix7"
V2FLY_DATA_URL = "https://raw.githubusercontent.com/v2fly/domain-list-community/master/data/"
# Mirror of https://ruleset.skk.moe/List/ip/telegram.conf, generated from
# Telegram's official https://core.telegram.org/resources/cidr.txt
SUKKA_TELEGRAM_IP_URL = "https://raw.githubusercontent.com/SukkaLab/ruleset.skk.moe/master/List/ip/telegram.conf"


@dataclass
class Service:
    output: str
    v2fly: str
    blackmatrix: str
    # v2fly categories not to follow through include:
    skip_includes: set[str] = field(default_factory=set)
    extra_ip_urls: list[str] = field(default_factory=list)


SERVICES = [
    Service("YouTube.list", "youtube", "YouTube.list"),
    # YouTube.list is matched before Google.list in surge-peizhi.conf.
    Service("Google.list", "google", "Google.list", skip_includes={"youtube"}),
    Service("Telegram.list", "telegram", "Telegram.list", extra_ip_urls=[SUKKA_TELEGRAM_IP_URL]),
    Service("PayPal.list", "paypal", "PayPal.list"),
    Service("Microsoft.list", "microsoft", "Microsoft.list", skip_includes={"github"}),
    Service(
        "Apple.list",
        "apple",
        "Apple_All_No_Resolve.list",
        skip_includes={"apple-intelligence"},
    ),
]


class V2flyData:
    def __init__(self) -> None:
        self.cache: dict[str, str] = {}

    def text(self, name: str) -> str:
        if name not in self.cache:
            self.cache[name] = fetch_text(V2FLY_DATA_URL + name)
        return self.cache[name]

    def rules(self, name: str, skip: set[str], visited: set[str] | None = None) -> list[str]:
        visited = set() if visited is None else visited
        if name in visited or name in skip:
            return []
        visited.add(name)

        rules: list[str] = []
        for raw_line in self.text(name).splitlines():
            line = raw_line.split("#", 1)[0].strip()
            if not line:
                continue
            # Drop attributes such as "@cn" and "&affiliation".
            value = line.split()[0]
            kind, sep, rest = value.partition(":")
            if not sep:
                kind, rest = "domain", value
            if kind == "include":
                rules += self.rules(rest.split("@", 1)[0], skip, visited)
            elif kind == "domain":
                rules.append(f"DOMAIN-SUFFIX,{rest.lower()}")
            elif kind == "full":
                rules.append(f"DOMAIN,{rest.lower()}")
            elif kind == "keyword":
                rules.append(f"DOMAIN-KEYWORD,{rest.lower()}")
            # regexp: entries have no Surge equivalent here; skip them.
        return rules


def build(service: Service, v2fly: V2flyData) -> list[str]:
    candidates = v2fly.rules(service.v2fly, service.skip_includes)
    candidates += parse_rules((BLACKMATRIX_DIR / service.blackmatrix).read_text())
    for url in service.extra_ip_urls:
        candidates += [
            rule for rule in parse_rules(fetch_text(url)) if rule.startswith(IP_RULE_PREFIXES)
        ]

    return list(dict.fromkeys(candidates))


# Keep the hand-maintained base separate so upstream removals propagate.
LOCAL = {
    "direct.list": ("Direct", "Acceleratedirectsites", "Publicdirectcdn"),
    "Lan.list": ("Lan", "LocalLan"),
    "Download.list": ("Download",),
    "Mail.list": ("Mail",),
    "WeChat.list": ("WeChat",),
}


def merge_category(base: list[str], *names: str) -> list[str]:
    return supplement(base, *(fetch_text(synlence_url(name)) for name in names))


def main() -> None:
    v2fly = V2flyData()
    outputs = {}
    for service in SERVICES:
        name = Path(service.output).stem
        outputs[service.output] = merge_category(build(service, v2fly), name)

    for filename, feeds in LOCAL.items():
        base = parse_source((REPO_ROOT / "sources" / "local" / filename).read_text())
        outputs[filename] = merge_category(base, *feeds)

    for filename, rules in outputs.items():
        (REPO_ROOT / filename).write_text("\n".join([f"# 规则数量: {len(rules)}"] + rules) + "\n")
        print(f"{filename}: {len(rules)} rules")


if __name__ == "__main__":
    main()
