"""Offline checks for generated Surge lists and existing routing priorities."""
import re
import unittest
from unittest.mock import patch

from generate_global_surge_rules import REPO_ROOT, RuleCoverage
from generate_service_surge_rules import LOCAL, add_feeds
from rule_merge import parse_source, supplement


def read(name):
    return parse_source((REPO_ROOT / name).read_text())


class MergeTest(unittest.TestCase):
    def test_only_exact_duplicates(self):
        source = """# TOTAL: 4
domain,A.Example
DOMAIN-SUFFIX,a.example
OR,((IP-ASN,1,no-resolve),(IP-ASN,2,no-resolve))
IP-CIDR,10.0.0.0/8"""
        result = supplement(["DOMAIN,a.example"], source, source)
        self.assertEqual(result, [
            "DOMAIN,a.example", "DOMAIN-SUFFIX,a.example",
            "OR,((IP-ASN,1,no-resolve),(IP-ASN,2,no-resolve))",
            "IP-CIDR,10.0.0.0/8,no-resolve",
        ])
        with self.assertRaises(ValueError):
            supplement([], "# TOTAL: 2\nDOMAIN,example.com")

    def test_lan_pattern(self):
        source = r"URL-REGEX,^https?://[a-z]([a-z0-9-]{0,61}[a-z0-9])?(?::\d+)?(?:/|$)"
        result, = supplement([], source)
        self.assertEqual(result.count(","), 1)
        for n in (1, 2, 62, 63, 64, 65):
            for tail in ("", "-", ":80/path", ".com"):
                url = "http://" + "x" * n + tail
                self.assertEqual(bool(re.match(source[10:], url)), bool(re.match(result[10:], url)))

    def test_keep_prior_group(self):
        owner = RuleCoverage(["DOMAIN,gspe1-ssl.ls.apple.com", "DOMAIN-SUFFIX,github.com"])
        with patch("generate_service_surge_rules.fetch_text", return_value=(
            "DOMAIN-KEYWORD,ls.apple.com\nDOMAIN-SUFFIX,github.com\nDOMAIN,other.example"
        )):
            self.assertEqual(add_feeds(["DOMAIN,custom.example"], ("Direct",), owner),
                             ["DOMAIN,custom.example", "DOMAIN,other.example"])

    def test_covered_rule_keeps_priority(self):
        base = ["DOMAIN-KEYWORD,microsoft"]
        rule = "DOMAIN-SUFFIX,microsoft.com"
        with patch("generate_service_surge_rules.fetch_text", return_value=rule):
            self.assertEqual(add_feeds(base, ("Microsoft",), RuleCoverage([rule])), base + [rule])

    def test_local_bases(self):
        for name in LOCAL:
            rules = read(name)
            self.assertEqual(len(rules), len(set(rules)), name)
            self.assertTrue(set(read("sources/local/" + name)) <= set(rules), name)

    def test_routes(self):
        for name in ["Lan.list", "direct.list", "Microsoft.list"]:
            actual = RuleCoverage(read(name))
            for host in ["github.com", "raw.githubusercontent.com", "objects.githubusercontent.com",
                         "gspe1-ssl.ls.apple.com", "guzzoni.smoot.apple.com", "api.github.com"]:
                self.assertFalse(actual.covers("DOMAIN," + host), (name, host))


if __name__ == "__main__":
    unittest.main()
