import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

import check_routes as checks
from generate_ai_surge_rules import normalize_rule
from generate_service_surge_rules import SERVICES, is_excluded


class RouteTests(unittest.TestCase):
    def test_exact_exclusions_keep_specific_hosts(self):
        services = {s.output: s for s in SERVICES}
        for name, values in checks.EXCLUDED.items():
            for value in values:
                for kind in ("DOMAIN", "DOMAIN-SUFFIX"):
                    rule = f"{kind},{value}"
                    child = f"{kind},specific.{value}"
                    if name == "AI.list":
                        self.assertIsNone(normalize_rule(rule))
                        self.assertEqual(normalize_rule(child), child)
                    else:
                        excluded = services[name].excluded_hosts
                        self.assertTrue(is_excluded(rule, excluded))
                        self.assertFalse(is_excluded(child, excluded))
        self.assertIn("gspe1-ssl.ls.apple.com", services["Apple.list"].excluded_hosts)

    def test_precedence_and_overlap(self):
        with TemporaryDirectory() as folder:
            root = Path(folder)
            config = root / "sample.conf"
            config.write_text("[Rule]\n" + "".join(
                f"RULE-SET,{checks.OWN_RULESET_PREFIX}{name}.list,{name}\n"
                for name in ("First", "Second")
            ))
            (root / "First.list").write_text(
                "DOMAIN-KEYWORD,brand\nDOMAIN,example.org\nIP-CIDR,10.0.0.0/8,no-resolve\n"
            )
            (root / "Second.list").write_text(
                "DOMAIN,brand.example\nDOMAIN-SUFFIX,example.org\nIP-CIDR,10.1.0.0/16,no-resolve\n"
            )
            with patch.object(checks, "EXCLUDED", {}), patch.object(
                checks, "EXPECTED", {"Second": ("brand.example",)}
            ):
                ordered, errors, findings = checks.audit(config)
            self.assertEqual(len(errors), 1)
            self.assertEqual(len(findings), 3)
            self.assertEqual(checks.first_match("example.org", ordered)[1], "First")
            self.assertEqual(checks.first_match("sub.example.org", ordered)[1], "Second")
