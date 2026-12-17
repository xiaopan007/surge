"""Regression checks for the three-source Surge merger."""
import unittest
from unittest.mock import patch

import generate_ai_surge_rules as ai
from rule_merge import parse_source


class MergeTests(unittest.TestCase):
    def test_only_equal_rules_collapse(self):
        rules = ai.merge_rules(
            "\ufeff# test\ndomain, Example.org\nIP-ASN,20473",
            "DOMAIN,example.org\nDOMAIN-SUFFIX,example.org\nIP-ASN,20473,no-resolve",
            "DOMAIN-KEYWORD,example\nPROCESS-NAME,SomeApp\nURL-REGEX,^https://x/A{1,2}",
        )
        self.assertEqual(rules, [
            "DOMAIN,example.org", "IP-ASN,20473,no-resolve",
            "DOMAIN-SUFFIX,example.org", "DOMAIN-KEYWORD,example",
            "PROCESS-NAME,SomeApp", "URL-REGEX,^https://x/A{1,2}",
        ])

    def test_all_sources_and_local_rules(self):
        fixtures = {
            ai.MERRY_AI_URL: "DOMAIN,api.github.com",
            ai.SYNLENCE_URL: "DOMAIN,unseen.example\nIP-CIDR,160.79.104.0/21",
            ai.SUKKA_AI_IP_URL: "DOMAIN,marker.example\nIP-CIDR,160.79.104.0/23",
        }
        with patch.object(ai, "fetch_text", side_effect=fixtures.__getitem__), \
             patch.object(ai, "AI_OUTPUT") as output, patch("builtins.print"):
            ai.main()
        header, *rules = output.write_text.call_args.args[0].splitlines()
        expected = set(ai.EXTRA_RULES + ai.HOST_PATTERNS)
        for source in fixtures.values():
            expected.update(parse_source(source))
        self.assertEqual(set(rules), expected)
        self.assertEqual(len(rules), len(expected))
        self.assertEqual(header, f"# 规则数量: {len(rules)}")

    def test_failed_download_does_not_replace_list(self):
        for bad in ("# empty", "<html>error</html>"):
            with patch.object(ai, "fetch_text", side_effect=["DOMAIN,one.test", bad, "DOMAIN,two.test"]), \
                 patch.object(ai, "AI_OUTPUT") as output:
                with self.assertRaises(ValueError):
                    ai.main()
                output.write_text.assert_not_called()


if __name__ == "__main__":
    unittest.main()
