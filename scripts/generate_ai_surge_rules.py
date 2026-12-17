#!/usr/bin/env python3
from __future__ import annotations

import ipaddress
import json
import os
import sys
import urllib.error
import re
from pathlib import Path

from generate_global_surge_rules import RuleCoverage, fetch_text, normalize_rule

# Domain sources: OnePiece Studio / merry and SynlenceLab / SynlenceRule (GPL-3.0).
SYNLENCE_URL = "https://raw.githubusercontent.com/SynlenceLab/SynlenceRule/main/Rules/Surge/AI/AI.list"
MERRY_AI_URL = "https://raw.githubusercontent.com/onepiece-studio/merry/refs/heads/main/Surge/AI.list"
# Sukka's AI IP list: ChatGPT Voice server IPs from OpenAI's published
# chatgpt-voice.json, plus AI provider ASNs. Voice calls connect by IP, so
# domain rules alone miss them. Mirror of https://ruleset.skk.moe/List/ip/ai.conf
SUKKA_AI_IP_URL = "https://raw.githubusercontent.com/SukkaLab/ruleset.skk.moe/master/List/ip/ai.conf"
VOICE_URL = "https://openai.com/chatgpt-voice.json"
REPO_ROOT = Path(__file__).resolve().parents[1]
AI_OUTPUT = REPO_ROOT / "AI.list"
SCOPE = REPO_ROOT / "sources" / "ai-domains.txt"

# onepiece-studio/merry keeps a curated list of mainstream overseas AI services
# with precise hosts. Append a few AI services it does not cover.
EXTRA_RULES = [
    # Cursor
    "DOMAIN-SUFFIX,cursorapi.com",
    "DOMAIN-SUFFIX,cursor-cdn.com",
    # Cici (ByteDance overseas AI)
    "DOMAIN-SUFFIX,cici.com",
    "DOMAIN-SUFFIX,ciciai.com",
    # JetBrains AI Assistant
    "DOMAIN-SUFFIX,jetbrains.ai",
    "DOMAIN-SUFFIX,grazie.ai",
    # Meta AI image generation
    "DOMAIN,imagine.meta.com",
    # Perplexity assets
    "DOMAIN,pplx-res.cloudinary.com",
    # Civitai
    "DOMAIN-SUFFIX,civitai.com",
    # Apple Intelligence: Private Cloud Compute relays and
    # ChatGPT extension.
    # Kept out of Apple.list by generate_service_surge_rules.py.
    "DOMAIN,apple-relay.apple.com",
    "DOMAIN,apple-relay.cloudflare.com",
    "DOMAIN,apple-relay.fastly-edge.com",
    "DOMAIN,apple-relay.akamaized.net",
    "DOMAIN,apple-relay.mask.apple-dns.net",
    "DOMAIN,cp4.cloudflare.com",
    "DOMAIN-SUFFIX,apple-carry-relay.cloudflare.com",
    "DOMAIN-SUFFIX,pcc.apple.com",
    "DOMAIN-SUFFIX,issuer.apple.com",
    "DOMAIN-SUFFIX,ropes.apple.com",
]

# Bind wildcard matches to the actual host suffix, including for HTTPS without MITM.
HOST_PATTERNS = [
    "DOMAIN,aiplatform.googleapis.com",
    "DOMAIN-WILDCARD,*-aiplatform.googleapis.com",
    "DOMAIN-WILDCARD,chatgpt-async-webps-prod-*-*.webpubsub.azure.com",
]
# Claude inbound ranges only. Do not merge broader outbound ranges or hosting ASNs.
# https://platform.claude.com/docs/en/api/ip-addresses
CLAUDE_IPS = [
    "IP-CIDR,160.79.104.0/23,no-resolve",
    "IP-CIDR,153.61.224.0/22,no-resolve",
    "IP-CIDR6,2607:6bc0::/48,no-resolve",
]
HOST = re.compile(r"[a-z0-9-]+(?:\.[a-z0-9-]+)+")


def domain_rules(text: str) -> list[str]:
    result = []
    for raw in text.splitlines():
        if not raw.strip().upper().startswith(("DOMAIN,", "DOMAIN-SUFFIX,")):
            continue
        rule = normalize_rule(raw)
        if not rule or not HOST.fullmatch(rule.partition(",")[2]):
            raise ValueError(f"Invalid domain rule: {raw!r}")
        result.append(rule)
    return result


def merge_domains(merry: str, synlence: str) -> tuple[list[str], list[str]]:
    scope = RuleCoverage([
        ("DOMAIN-SUFFIX," + line[1:] if line.startswith(".") else "DOMAIN," + line)
        for line in SCOPE.read_text().splitlines() if line and not line.startswith("#")
    ])
    accepted = []
    rejected = set()
    for name, text in (("merry", merry), ("SynlenceLab", synlence)):
        candidates = domain_rules(text)
        if len(set(candidates)) < 50 or "DOMAIN-SUFFIX,openai.com" not in candidates:
            raise ValueError(f"{name}: incomplete AI list")
        for rule in candidates:
            host = rule.partition(",")[2]
            if scope.covers(rule):
                accepted.append(rule)
            elif host in scope.exact:
                # Never expand a shared provider's exact host to all subdomains.
                accepted.append("DOMAIN," + host)
            else:
                rejected.add(host)
    merged = list(dict.fromkeys(accepted + EXTRA_RULES + HOST_PATTERNS))
    coverage = RuleCoverage(merged)
    return [r for r in merged if not coverage.covers_strictly(r)], sorted(rejected)


def voice_networks() -> set[ipaddress.IPv4Network]:
    # Some CI runners cannot reach openai.com. Keep the existing mirror usable.
    try:
        data = json.loads(fetch_text(VOICE_URL))
    except (RuntimeError, urllib.error.URLError, json.JSONDecodeError) as error:
        print(f"Voice feed unavailable, using Sukka: {error}", file=sys.stderr)
        return set()
    networks = {ipaddress.IPv4Network(entry["ipv4Prefix"]) for entry in data["prefixes"]}
    if len(networks) < 100 or any(not n.is_global or n.prefixlen < 24 for n in networks):
        raise ValueError("Unexpected ChatGPT Voice feed")
    return networks


def ip_rules(text: str) -> list[str]:
    # Synlence also contains shared hosting IPs. Keep its IP rules out.
    networks = set()
    for line in text.splitlines():
        if line.startswith("IP-CIDR,"):
            network = ipaddress.IPv4Network(line.split(",")[1])
            if not network.is_global or network.prefixlen < 24:
                raise ValueError(f"Unexpected voice network: {network}")
            networks.add(network)
    if len(networks) < 100:
        raise ValueError("Incomplete Sukka voice list")
    official = voice_networks()
    if official:
        if set(ipaddress.collapse_addresses(networks)) != set(ipaddress.collapse_addresses(official)):
            print("Voice feeds differ, using current OpenAI prefixes", file=sys.stderr)
            networks = official
    voice = [f"IP-CIDR,{net},no-resolve" for net in ipaddress.collapse_addresses(networks)]
    return CLAUDE_IPS + voice + ["IP-ASN,399358,no-resolve"]


def main() -> None:
    domains, skipped = merge_domains(fetch_text(MERRY_AI_URL), fetch_text(SYNLENCE_URL))
    ips = ip_rules(fetch_text(SUKKA_AI_IP_URL))
    rules = domains + ips
    report = f"AI: {len(domains)} host rules, {len(ips)} IP/ASN rules. Outside reviewed scope:\n"
    report += "\n".join(f"- `{host}`" for host in skipped)
    print(report)
    if os.getenv("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as out:
            print(report, file=out)
    AI_OUTPUT.write_text("\n".join([f"# 规则数量: {len(rules)}"] + rules) + "\n")


if __name__ == "__main__":
    main()
