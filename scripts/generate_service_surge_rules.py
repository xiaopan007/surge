#!/usr/bin/env python3
"""Build per-service Surge rulesets (YouTube, Google, Telegram, PayPal,
Microsoft, Apple).

Each list merges:
  * v2fly/domain-list-community (maintained, updated daily), with its
    include: entries resolved;
  * blackmatrix7's final list (repository archived on 2026-11-28, frozen copy
    in sources/blackmatrix7/), which also carries IP, process-name and
    user-agent rules that v2fly does not have;
  * extra sources noted per service below.
The base lists retain their original coverage reduction. Synlence additions
use exact deduplication, with prior ownership for conflicting routes.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from rule_merge import parse_source, supplement, synlence_url
from generate_global_surge_rules import (
    IP_RULE_PREFIXES,
    RuleCoverage,
    fetch_text,
    normalize_rule,
    parse_rules,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
BLACKMATRIX_DIR = REPO_ROOT / "sources" / "blackmatrix7"
V2FLY_DATA_URL = "https://raw.githubusercontent.com/v2fly/domain-list-community/master/data/"
# Mirror of https://ruleset.skk.moe/List/ip/telegram.conf, generated from
# Telegram's official https://core.telegram.org/resources/cidr.txt
SUKKA_TELEGRAM_IP_URL = "https://raw.githubusercontent.com/SukkaLab/ruleset.skk.moe/master/List/ip/telegram.conf"

# Apple Intelligence hosts belong in the AI policy group (they are added by
# generate_ai_surge_rules.py), so keep them out of Apple.list. Note: v2fly says
# gspe1-ssl.ls.apple.com (region check) also serves eSIM region checks, China
# Apple Maps, Apple Watch health-feature availability and Wi-Fi Calling; it is
# routed to AI on purpose.
APPLE_INTELLIGENCE_HOSTS = {
    "apple-relay.apple.com",
    "apple-relay.cloudflare.com",
    "apple-relay.fastly-edge.com",
    "apple-relay.akamaized.net",
    "apple-relay.mask.apple-dns.net",
    "gspe1-ssl.ls.apple.com",
}


@dataclass
class Service:
    output: str
    v2fly: str
    blackmatrix: str
    # v2fly categories not to follow through include:
    skip_includes: set[str] = field(default_factory=set)
    excluded_hosts: set[str] = field(default_factory=set)
    extra_ip_urls: list[str] = field(default_factory=list)


SERVICES = [
    Service("YouTube.list", "youtube", "YouTube.list"),
    # YouTube.list is matched before Google.list in surge-peizhi.conf.
    Service("Google.list", "google", "Google.list", skip_includes={"youtube"}),
    Service("Telegram.list", "telegram", "Telegram.list", extra_ip_urls=[SUKKA_TELEGRAM_IP_URL]),
    Service("PayPal.list", "paypal", "PayPal.list"),
    # GitHub stays in Global: direct access from mainland China is unreliable.
    Service("Microsoft.list", "microsoft", "Microsoft.list", skip_includes={"github"}),
    Service(
        "Apple.list",
        "apple",
        "Apple_All_No_Resolve.list",
        skip_includes={"apple-intelligence"},
        excluded_hosts=APPLE_INTELLIGENCE_HOSTS,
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


def blackmatrix_rules(name: str) -> list[str]:
    rules = parse_rules((BLACKMATRIX_DIR / name).read_text())
    # Compound rules (OR/AND) only repeat the plain rules next to them.
    return [rule for rule in rules if not rule.startswith(("OR,", "AND,", "NOT,"))]


def is_excluded(rule: str, hosts: set[str]) -> bool:
    rule_type, _, value = rule.partition(",")
    return rule_type in {"DOMAIN", "DOMAIN-SUFFIX"} and value in hosts


def build(service: Service, v2fly: V2flyData) -> list[str]:
    candidates = v2fly.rules(service.v2fly, service.skip_includes)
    candidates += blackmatrix_rules(service.blackmatrix)
    for url in service.extra_ip_urls:
        candidates += [
            rule for rule in parse_rules(fetch_text(url)) if rule.startswith(IP_RULE_PREFIXES)
        ]

    seen: set[str] = set()
    rules: list[str] = []
    for candidate in candidates:
        rule = normalize_rule(candidate)
        if rule and rule not in seen and not is_excluded(rule, service.excluded_hosts):
            seen.add(rule)
            rules.append(rule)

    coverage = RuleCoverage(rules)
    return [rule for rule in rules if not coverage.covers_strictly(rule)]


# Keep the hand-maintained base separate so upstream removals propagate.
LOCAL = {
    "direct.list": ("Direct",),
    "Lan.list": ("Lan", "LocalLan"),
    "Download.list": ("Download",),
    "Mail.list": ("Mail",),
    "WeChat.list": ("WeChat",),
}
SERVICE_FEEDS = {"Apple", "Google", "Telegram", "Microsoft"}


def conflicts(rule: str, owner: RuleCoverage) -> bool:
    kind, _, host = rule.partition(",")
    if kind in {"DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD"}:
        if owner.covers("DOMAIN," + host):
            return True
        if kind == "DOMAIN-KEYWORD":
            return any(host in value for value in owner.exact | owner.suffixes)
        if kind == "DOMAIN-SUFFIX":
            return any(value.endswith("." + host) for value in owner.exact | owner.suffixes)
    return rule in owner.rules


def add_feeds(base: list[str], names: tuple[str, ...], owner=None) -> list[str]:
    merged = supplement(base, *(fetch_text(synlence_url(name)) for name in names))
    if owner is None:
        return merged
    # A rule already matched by this group cannot steal a later group's traffic.
    original = RuleCoverage(base)
    return [r for r in merged if original.covers(r) or not conflicts(r, owner)]


def main() -> None:
    v2fly = V2flyData()
    outputs = {}
    global_rules = parse_source((REPO_ROOT / "Global.list").read_text())
    ai = parse_source((REPO_ROOT / "AI.list").read_text())
    # GitHub and its download hosts have historically been routed via Global.
    github = v2fly.rules("github", set())
    microsoft_owner = RuleCoverage(global_rules + github + ai)
    for service in SERVICES:
        rules = build(service, v2fly)
        name = Path(service.output).stem
        if name in SERVICE_FEEDS:
            owner = microsoft_owner if name == "Microsoft" else None
            rules = add_feeds(rules, (name,), owner)
        outputs[service.output] = rules

    # New early DIRECT rules must not override existing service assignments.
    protected = ai + global_rules
    for rules in outputs.values():
        protected.extend(rules)
    for filename in ("Mail.list", "WeChat.list"):
        protected.extend(parse_source((REPO_ROOT / "sources" / "local" / filename).read_text()))
    direct_owner = RuleCoverage(protected)
    for filename, feeds in LOCAL.items():
        base = parse_source((REPO_ROOT / "sources" / "local" / filename).read_text())
        owner = direct_owner if filename in {"direct.list", "Lan.list"} else None
        outputs[filename] = add_feeds(base, feeds, owner)

    for filename, rules in outputs.items():
        (REPO_ROOT / filename).write_text("\n".join([f"# 规则数量: {len(rules)}"] + rules) + "\n")
        print(f"{filename}: {len(rules)} rules")


if __name__ == "__main__":
    main()
