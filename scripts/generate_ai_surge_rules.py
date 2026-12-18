#!/usr/bin/env python3
from __future__ import annotations

import sys
import time
import urllib.error
import urllib.request
from pathlib import Path


MERRY_AI_URL = "https://raw.githubusercontent.com/onepiece-studio/merry/refs/heads/main/Surge/AI.list"
# Sukka's AI IP list: ChatGPT Voice server IPs from OpenAI's published
# chatgpt-voice.json, plus AI provider ASNs. Voice calls connect by IP, so
# domain rules alone miss them. Mirror of https://ruleset.skk.moe/List/ip/ai.conf
SUKKA_AI_IP_URL = "https://raw.githubusercontent.com/SukkaLab/ruleset.skk.moe/master/List/ip/ai.conf"
REPO_ROOT = Path(__file__).resolve().parents[1]
AI_OUTPUT = REPO_ROOT / "AI.list"
MAX_FETCH_ATTEMPTS = 4
RETRYABLE_HTTP_STATUS = {403, 429, 500, 502, 503, 504}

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
    # Apple Intelligence: region check, Private Cloud Compute relays and
    # ChatGPT extension.
    # Kept out of Apple.list by generate_service_surge_rules.py.
    "DOMAIN,apple-relay.apple.com",
    "DOMAIN,apple-relay.cloudflare.com",
    "DOMAIN,apple-relay.fastly-edge.com",
    "DOMAIN,apple-relay.akamaized.net",
    "DOMAIN,apple-relay.mask.apple-dns.net",
    "DOMAIN,gspe1-ssl.ls.apple.com",
    "DOMAIN,cp4.cloudflare.com",
    "DOMAIN-SUFFIX,apple-carry-relay.cloudflare.com",
    "DOMAIN-SUFFIX,pcc.apple.com",
    "DOMAIN-SUFFIX,issuer.apple.com",
    "DOMAIN-SUFFIX,ropes.apple.com",
]

EXCLUDED_EXACT_VALUES = {
    # Shared sign-in and API hosts follow their provider's policy.
    "microsoftonline.com",
    "api.github.com",
    "oauth2.googleapis.com",
    "apis.google.com",
    # iCloud/CloudKit sync should stay out of AI policy groups.
    "gateway.icloud.com",
}

EXCLUDED_TREE_SUFFIXES = {
    "apple-cloudkit.com",
    "icloud-content.com",
    "icloud-content.com.cn",
    "icloud.com",
    "icloud.com.cn",
}

IP_RULE_PREFIXES = ("IP-CIDR,", "IP-CIDR6,", "IP-ASN,")
RULE_OPTIONS = {"extended-matching", "no-resolve"}


def fetch_text(url: str) -> str:
    request = urllib.request.Request(
        url,
        headers={"User-Agent": "xiaopan007-surge-ai-builder"},
    )
    for attempt in range(1, MAX_FETCH_ATTEMPTS + 1):
        try:
            with urllib.request.urlopen(request, timeout=30) as response:
                return response.read().decode("utf-8")
        except urllib.error.HTTPError as error:
            if error.code not in RETRYABLE_HTTP_STATUS:
                raise
            last_error = error
        except (TimeoutError, urllib.error.URLError) as error:
            last_error = error

        if attempt < MAX_FETCH_ATTEMPTS:
            delay = 2 ** (attempt - 1)
            print(
                f"Fetch attempt {attempt} failed for {url}; retrying in {delay}s",
                file=sys.stderr,
            )
            time.sleep(delay)

    raise RuntimeError(
        f"Failed to fetch {url} after {MAX_FETCH_ATTEMPTS} attempts"
    ) from last_error


def normalize_rule(raw_line: str) -> str | None:
    line = raw_line.strip()
    if not line or line.startswith("#"):
        return None

    parts = [part.strip() for part in line.split(",")]
    while parts and parts[-1].lower() in RULE_OPTIONS:
        parts.pop()
    line = ",".join(parts)

    rule_type = parts[0].upper() if parts else ""
    rule_value = parts[1].lower() if len(parts) > 1 else ""
    if rule_value in EXCLUDED_EXACT_VALUES:
        return None
    if any(rule_value == suffix or rule_value.endswith(f".{suffix}") for suffix in EXCLUDED_TREE_SUFFIXES):
        return None
    if line.startswith(IP_RULE_PREFIXES) and not line.lower().endswith(",no-resolve"):
        line = f"{line},no-resolve"

    return line


def write_ruleset(path: Path, rules: list[str]) -> None:
    path.write_text("\n".join([f"# 规则数量: {len(rules)}"] + rules) + "\n")


def main() -> None:
    seen: set[str] = set()
    rules: list[str] = []

    sukka_ip_lines = [
        line
        for line in fetch_text(SUKKA_AI_IP_URL).splitlines()
        if line.strip().startswith(IP_RULE_PREFIXES)
    ]
    raw_lines = fetch_text(MERRY_AI_URL).splitlines() + EXTRA_RULES + sukka_ip_lines
    for raw_line in raw_lines:
        rule = normalize_rule(raw_line)
        if rule and rule not in seen:
            seen.add(rule)
            rules.append(rule)

    write_ruleset(AI_OUTPUT, rules)

if __name__ == "__main__":
    main()
