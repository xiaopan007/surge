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
Rules that a broader rule in the same list already matches are dropped.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from source_checks import HOST, validate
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
    Service(
        "Microsoft.list", "microsoft", "Microsoft.list",
        skip_includes={"github"},
        # Exclude shared CDN suffixes but retain service-specific hosts.
        excluded_hosts={
            "akadns.net", "edgesuite.net", "b.akamaiedge.net",
            "g.akamaiedge.net", "tenor.com",
        },
    ),
    Service(
        "Apple.list",
        "apple",
        "Apple_All_No_Resolve.list",
        skip_includes={"apple-intelligence"},
        excluded_hosts=APPLE_INTELLIGENCE_HOSTS | {"akadns.net", "crashlytics.com"},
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
        entries = 0
        for raw_line in self.text(name).splitlines():
            line = raw_line.split("#", 1)[0].strip()
            if not line:
                continue
            # Drop attributes such as "@cn" and "&affiliation".
            entries += 1
            value, *attributes = line.split()
            if any(not a.startswith(("@", "&")) for a in attributes):
                raise ValueError(f"Invalid v2fly attributes in {name}")
            kind, sep, rest = value.partition(":")
            if not sep:
                kind, rest = "domain", value
            if not rest or kind not in {"domain", "full", "keyword", "include", "regexp"}:
                raise ValueError(f"Invalid v2fly entry in {name}")
            if kind in {"domain", "full"} and not HOST.fullmatch(rest):
                raise ValueError(f"Invalid v2fly host in {name}")
            if kind == "include":
                rules += self.rules(rest.split("@", 1)[0], skip, visited)
            elif kind == "domain":
                rules.append(f"DOMAIN-SUFFIX,{rest.lower()}")
            elif kind == "full":
                rules.append(f"DOMAIN,{rest.lower()}")
            elif kind == "keyword":
                rules.append(f"DOMAIN-KEYWORD,{rest.lower()}")
            # regexp: entries have no Surge equivalent here; skip them.
        if not entries:
            raise ValueError(f"Empty v2fly source: {name}")
        return rules


def blackmatrix_rules(name: str) -> list[str]:
    rules = parse_rules(validate((BLACKMATRIX_DIR / name).read_text(), name))
    # Compound rules (OR/AND) only repeat the plain rules next to them.
    return [rule for rule in rules if not rule.startswith(("OR,", "AND,", "NOT,"))]


def is_excluded(rule: str, hosts: set[str]) -> bool:
    rule_type, _, value = rule.partition(",")
    return rule_type in {"DOMAIN", "DOMAIN-SUFFIX"} and value in hosts


def build(service: Service, v2fly: V2flyData) -> list[str]:
    candidates = v2fly.rules(service.v2fly, service.skip_includes)
    candidates += blackmatrix_rules(service.blackmatrix)
    for url in service.extra_ip_urls:
        source = validate(fetch_text(url), "Sukka Telegram", require_ip=True)
        candidates += [rule for rule in parse_rules(source) if rule.startswith(IP_RULE_PREFIXES)]

    seen: set[str] = set()
    rules: list[str] = []
    for candidate in candidates:
        rule = normalize_rule(candidate)
        if rule and rule not in seen and not is_excluded(rule, service.excluded_hosts):
            seen.add(rule)
            rules.append(rule)

    coverage = RuleCoverage(rules)
    return [rule for rule in rules if not coverage.covers_strictly(rule)]


def main() -> None:
    v2fly = V2flyData()
    outputs = [(service, build(service, v2fly)) for service in SERVICES]
    for service, rules in outputs:
        path = REPO_ROOT / service.output
        path.write_text("\n".join([f"# 规则数量: {len(rules)}"] + rules) + "\n")
        print(f"{service.output}: {len(rules)} rules")


if __name__ == "__main__":
    main()
