#!/usr/bin/env python3
from __future__ import annotations

from pathlib import Path

from generate_global_surge_rules import fetch_text
from source_checks import validate


MERRY_AI_URL = "https://raw.githubusercontent.com/onepiece-studio/merry/refs/heads/main/Surge/AI.list"
# Sukka's AI IP list: ChatGPT Voice server IPs from OpenAI's published
# chatgpt-voice.json, plus AI provider ASNs. Voice calls connect by IP, so
# domain rules alone miss them. Mirror of https://ruleset.skk.moe/List/ip/ai.conf
SUKKA_AI_IP_URL = "https://raw.githubusercontent.com/SukkaLab/ruleset.skk.moe/master/List/ip/ai.conf"
REPO_ROOT = Path(__file__).resolve().parents[1]
AI_OUTPUT = REPO_ROOT / "AI.list"

PINNED_AI_HOSTS = (
    # Microsoft and GitHub Copilot
    "copilot.com",
    "copilot-proxy.githubusercontent.com",
    "copilot-telemetry-service.githubusercontent.com",
    "copilot-telemetry.githubusercontent.com",
    "copilotprodattachments.blob.core.windows.net",
    "production-copilot-host-westus.webpubsub.azure.com",
    "production-copilot-host-centralus.webpubsub.azure.com",
    "production-copilot-host-centralus-02.webpubsub.azure.com",
    "production-copilot-host-eastasia.webpubsub.azure.com",
    "production-copilot-host-austriaeast.webpubsub.azure.com",
    "production-copilot-host-westus3.webpubsub.azure.com",
    "production-copilot-host.webpubsub.azure.com",
    # Google AI services and Labs
    "aicode.clients.google.com",
    "aicode.clients6.google.com",
    "alkalicore-pa.clients.google.com",
    "alkalimakersuite-pa.clients.google.com",
    "webchannel-alkalimakersuite-pa.clients.google.com",
    "notebooklm.googleapis.com",
    "antigravity.google.com",
    "antigravity.static.usercontent.goog",
    "labs.google.com",
    "opal.google",
    "opal.google.com",
    "flow.google",
    "ai.studio",
)

# onepiece-studio/merry keeps a curated list of mainstream overseas AI services
# with precise hosts. Append a few AI services it does not cover.
EXTRA_RULES = [
    # Required by the routing checks even if merry removes these hosts.
    "DOMAIN,m365.cloud.microsoft",
    "DOMAIN,copilot.cloud.microsoft",
    "DOMAIN,copilot.microsoft.com",
    *(f"DOMAIN,{host}" for host in PINNED_AI_HOSTS),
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
    # Ordinary Siri follows Apple. Keep PCC and the extension relay in AI.
    "guzzoni.smoot.apple.com",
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


def normalize_rule(raw_line: str) -> str | None:
    line = raw_line.strip()
    if not line or line.startswith(("#", "//", ";")):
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

    sukka = validate(fetch_text(SUKKA_AI_IP_URL), "Sukka AI", require_ip=True)
    merry = validate(fetch_text(MERRY_AI_URL), "merry AI")
    if not any(line.strip().startswith(("DOMAIN,", "DOMAIN-SUFFIX,")) for line in merry.splitlines()):
        raise ValueError("merry AI: no domains")
    sukka_ip_lines = [
        line
        for line in sukka.splitlines()
        if line.strip().startswith(IP_RULE_PREFIXES)
    ]
    raw_lines = merry.splitlines() + EXTRA_RULES + sukka_ip_lines
    for raw_line in raw_lines:
        rule = normalize_rule(raw_line)
        if rule and rule not in seen:
            seen.add(rule)
            rules.append(rule)

    write_ruleset(AI_OUTPUT, rules)

if __name__ == "__main__":
    main()
