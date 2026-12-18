"""Offline checks of ordered Surge domain rules and CIDR overlaps."""
from __future__ import annotations

import os
from ipaddress import ip_network
from pathlib import Path

from generate_ai_surge_rules import PINNED_AI_HOSTS
from source_checks import validate, warn
from generate_global_surge_rules import CONFIG, OWN_RULESET_PREFIX, RuleCoverage, parse_rules

# Check the ordinary Siri endpoints separately from the AI relays.
EXPECTED = {
    "AI": (
        *PINNED_AI_HOSTS,
        "apple-relay.apple.com", "apple-relay.cloudflare.com",
        "apple-relay.fastly-edge.com", "apple-relay.mask.apple-dns.net",
        "cp4.cloudflare.com", "gspe1-ssl.ls.apple.com",
        "copilot.cloud.microsoft", "copilot.microsoft.com", "m365.cloud.microsoft",
    ),
    "Apple": (
        "guzzoni.apple.com", "guzzoni.smoot.apple.com",
        "appldnld.apple.com.edgesuite.net", "ls.apple.com.edgesuite.net",
        "e16991.b.akamaiedge.net", "apple.com.akadns.net", "api.smoot.apple.com",
    ),
    "Google": ("tenor.com", "crashlytics.com", "oauth2.googleapis.com", "apis.google.com"),
    "Microsoft": ("login.microsoftonline.com", "cy2.settings.data.microsoft.com.akadns.net"),
    "Global": ("api.github.com",),
}
EXCLUDED = {
    "Microsoft.list": {"akadns.net", "edgesuite.net", "b.akamaiedge.net",
                       "g.akamaiedge.net", "tenor.com"},
    "Apple.list": {"akadns.net", "crashlytics.com"},
    "AI.list": {"api.github.com", "microsoftonline.com", "apis.google.com",
                "oauth2.googleapis.com", "guzzoni.smoot.apple.com"},
}


def load_sets(config: Path):
    active = False
    for line in config.read_text().splitlines():
        line = line.strip()
        if line.startswith("["):
            active = line == "[Rule]"
        if not active or not line or line.startswith(("#", ";")):
            continue
        fields = [f.strip() for f in line.split(",")]
        kind = fields[0].upper()
        if kind == "RULE-SET":
            url, policy = fields[1:3]
            if not url.startswith(OWN_RULESET_PREFIX):
                warn("分流模拟跳过外部规则集，实际命中可能受其影响。")
                continue
            path = config.parent / url.removeprefix(OWN_RULESET_PREFIX)
            rules = parse_rules(validate(path.read_text(), path.name))
            if not rules:
                raise ValueError(f"Empty list: {path.name}")
            yield path.name, policy, rules
        elif kind in {"DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD"}:
            yield config.name, fields[2], [f"{kind},{fields[1].lower()}"]


def first_match(host, ordered):
    for name, policy, coverage in ordered:
        if coverage.covers("DOMAIN," + host):
            return name, policy
    return "-", "-"


def audit(config=CONFIG):
    ordered = []
    networks = {4: [], 6: []}
    errors, findings = [], []
    seen = set()
    for name, policy, rules in load_sets(config):
        seen.add(name)
        for rule in rules:
            kind, value, *_ = rule.split(",")
            if kind in {"DOMAIN", "DOMAIN-SUFFIX"}:
                if value in EXCLUDED.get(name, ()):
                    errors.append(f"{name} 重新收录 {rule}")
                winner, group = first_match(value, ordered)
                if group not in ("-", policy):
                    findings.append(f"{name} ({policy}) {value} 优先命中 {winner} ({group})")
            elif kind == "DOMAIN-KEYWORD":
                for other, group, coverage in ordered:
                    if any(keyword in value for keyword in coverage.keywords):
                        if policy != group:
                            findings.append(f"{name} 关键词 {value} 被 {other} 的关键词覆盖")
                        break
            elif kind in {"IP-CIDR", "IP-CIDR6"}:
                net = ip_network(value, strict=False)
                for prior, other, group in networks[net.version]:
                    if group != policy and net.overlaps(prior):
                        findings.append(f"{name} ({policy}) {net} 与 {other} ({group}) {prior} 重叠")
                networks[net.version].append((net, name, policy))
        ordered.append((name, policy, RuleCoverage(rules)))

    for missing in EXCLUDED.keys() - seen:
        errors.append(f"缺少 {missing}")
    for expected, hosts in EXPECTED.items():
        for host in hosts:
            winner, group = first_match(host, ordered)
            if group != expected:
                errors.append(f"{host} 应走 {expected}，实际命中 {winner} ({group})")
    return ordered, errors, findings


def main():
    ordered, errors, findings = audit()
    report = ["## Surge 分流检查", "",
              f"已检查 {sum(map(len, EXPECTED.values()))} 个固定主机和 {sum(map(len, EXCLUDED.values()))} 项排除规则。"
              f"发现 {len(errors)} 项错误，{len(findings)} 项跨组重叠。",
              "按配置顺序检查域名、后缀基域和关键词，另查 IPv4 与 IPv6 网段交集。"
              "重叠可由分流优先级产生，不自动删除。", ""]
    for host in ("guzzoni.apple.com", "guzzoni.smoot.apple.com", "m365.cloud.microsoft"):
        report.append(f"- {host} → {first_match(host, ordered)[1]}")
    report += ["", *("- " + item for item in errors), *("- " + item for item in findings[:50])]
    if len(findings) > 50:
        report.append("完整重叠清单见任务日志。")
    print("\n".join(report + findings[50:]))
    if summary := os.getenv("GITHUB_STEP_SUMMARY"):
        with open(summary, "a", encoding="utf-8") as out:
            print("\n".join(report), file=out)
    if errors:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
