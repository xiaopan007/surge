#!/usr/bin/env python3
from __future__ import annotations

from pathlib import Path

from generate_global_surge_rules import fetch_text
from rule_merge import merge_rules, synlence_url

# Domain sources: OnePiece Studio / merry and SynlenceLab / SynlenceRule (GPL-3.0).
SYNLENCE_URL = synlence_url("AI")
MERRY_AI_URL = "https://raw.githubusercontent.com/onepiece-studio/merry/refs/heads/main/Surge/AI.list"
# Sukka's AI IP list: ChatGPT Voice server IPs from OpenAI's published
# chatgpt-voice.json, plus AI provider ASNs. Voice calls connect by IP, so
# domain rules alone miss them. Mirror of https://ruleset.skk.moe/List/ip/ai.conf
SUKKA_AI_IP_URL = "https://raw.githubusercontent.com/SukkaLab/ruleset.skk.moe/master/List/ip/ai.conf"
AI_OUTPUT = Path(__file__).resolve().parents[1] / "AI.list"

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

# Bind wildcard matches to the actual host suffix, including for HTTPS without MITM.
HOST_PATTERNS = [
    "DOMAIN,aiplatform.googleapis.com",
    "DOMAIN-WILDCARD,*-aiplatform.googleapis.com",
    "DOMAIN-WILDCARD,chatgpt-async-webps-prod-*-*.webpubsub.azure.com",
]


def main() -> None:
    rules = merge_rules(
        fetch_text(MERRY_AI_URL),
        "\n".join(EXTRA_RULES + HOST_PATTERNS),
        fetch_text(SYNLENCE_URL),
        fetch_text(SUKKA_AI_IP_URL),
    )
    AI_OUTPUT.write_text("\n".join([f"# 规则数量: {len(rules)}", *rules]) + "\n")
    print(f"AI.list: {len(rules)} rules")


if __name__ == "__main__":
    main()
