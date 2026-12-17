"""Offline checks on the generated lists using the repository's rule order."""
from fnmatch import fnmatchcase
from ipaddress import ip_network
import unittest

from generate_ai_surge_rules import AI_OUTPUT, CLAUDE_IPS, merge_domains, ip_rules
from generate_global_surge_rules import (
    OUTPUT, RuleCoverage, earlier_ruleset_urls, parse_rules, read_ruleset,
)


class AIRules(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rules = parse_rules(AI_OUTPUT.read_text())
        cls.groups = [
            (url.split("/")[-1], RuleCoverage(parse_rules(read_ruleset(url))))
            for url in earlier_ruleset_urls()
        ] + [("Global.list", RuleCoverage(parse_rules(OUTPUT.read_text())))]

    def test_routing(self):
        expected = {
            "Microsoft.list": "login.microsoftonline.com m365.cloud.microsoft edgeservices.bing.com",
            "Google.list": (
                "apis.google.com geller-pa.googleapis.com proactivebackend-pa.googleapis.com "
                "waa-pa.clients6.google.com labs.google oauth2.googleapis.com colab.google.com"
            ),
            "Apple.list": "gspe1-ssl.ls.apple.com guzzoni.smoot.apple.com api.apple-cloudkit.com",
            "Global.list": (
                "api.github.com api.search.brave.com grep.app zed.dev v0.app muse.ai "
                "o33249.ingest.sentry.io o33249.ingest.us.sentry.io o1158394.ingest.us.sentry.io "
                "anthropic-com.ghost.io browser-intake-us5-datadoghq.com "
                "http-intake.logs.us5.datadoghq.com challenges.cloudflare.com"
            ),
            "AI.list": (
                "chatgpt.com api.openai.com api.anthropic.com gemini.google.com "
                "notebooklm.googleapis.com copilot-proxy.githubusercontent.com grok.x.com "
                "api.githubcopilot.com apple-relay.apple.com cp4.cloudflare.com "
                "aiplatform.googleapis.com us-east1-aiplatform.googleapis.com "
                "chatgpt-async-webps-prod-eastus-1.webpubsub.azure.com"
            ),
        }
        for group, hosts in expected.items():
            for host in hosts.split():
                with self.subTest(host=host):
                    for name, coverage in self.groups:
                        if coverage.covers("DOMAIN," + host) or any(
                            fnmatchcase(host, rule.split(",")[1])
                            for rule in coverage.rules if rule.startswith("DOMAIN-WILDCARD,")
                        ):
                            self.assertEqual(name, group)
                            break
                    else:
                        self.fail("No explicit destination for " + host)

    def test_scope(self):
        coverage = RuleCoverage(self.rules)
        self.assertEqual(len(self.rules), len(coverage.rules))
        self.assertFalse(coverage.keywords)
        self.assertFalse(any(coverage.covers_strictly(rule) for rule in self.rules))
        for rule in self.rules:
            self.assertIn(rule.split(",")[0], {
                "DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-WILDCARD", "IP-CIDR", "IP-CIDR6", "IP-ASN"
            })
        self.assertTrue(set(CLAUDE_IPS) <= coverage.rules)
        self.assertEqual([r for r in self.rules if r.startswith("IP-ASN,")],
                         ["IP-ASN,399358,no-resolve"])
        nets = sorted(ip_network(r.split(",")[1]) for r in self.rules if r.startswith("IP-CIDR,"))
        self.assertFalse(any(a.overlaps(b) for a, b in zip(nets, nets[1:])))

    def test_untrusted_additions(self):
        sample = "\n".join(r for r in self.rules if r.startswith(("DOMAIN,", "DOMAIN-SUFFIX,")))
        merged, skipped = merge_domains(sample, sample + """
DOMAIN-SUFFIX,google.com
DOMAIN,New.Example.org
DOMAIN-SUFFIX,api.github.com
DOMAIN,api.OPENAI.com
DOMAIN-SUFFIX,oauth2.googleapis.com
DOMAIN-SUFFIX,gemini.gstatic.com
PROCESS-NAME,codex
DOMAIN-KEYWORD,openai
IP-ASN,20473
""")
        self.assertEqual(skipped, ["api.github.com", "google.com", "new.example.org", "oauth2.googleapis.com"])
        self.assertNotIn("DOMAIN,api.openai.com", merged)
        self.assertNotIn("DOMAIN-SUFFIX,gemini.gstatic.com", merged)
        self.assertFalse(any(r.startswith(("PROCESS-", "IP-", "DOMAIN-KEYWORD")) for r in merged))
        with self.assertRaises(ValueError):
            merge_domains(sample, "<html>empty</html>")
        with self.assertRaises(ValueError):
            ip_rules("IP-CIDR,0.0.0.0/0")


if __name__ == "__main__":
    unittest.main()
